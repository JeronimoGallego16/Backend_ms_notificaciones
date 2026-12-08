"""Notification service configuration.

Real Gmail delivery requires GMAIL_SENDER to be an authorized sender and a
Gmail OAuth client file at credentials/credentials.json. On first use, the
OAuth flow authorizes the Gmail send scope and stores its local token in
credentials/token.pickle. Keep both credential files out of source control.
"""

import base64
import hashlib
import hmac
import html
import logging
import os
import pickle
import secrets
import tempfile
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from functools import lru_cache, partial
from pathlib import Path
from typing import Any, AsyncIterator

import httplib2
from fastapi import FastAPI, Header, HTTPException, status
from google.auth.transport.requests import Request
from google_auth_httplib2 import AuthorizedHttp
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import Resource, build
from pydantic import BaseModel, ConfigDict, Field


logger = logging.getLogger(__name__)
SCOPES = ["https://www.googleapis.com/auth/gmail.send"]
GMAIL_HTTP_TIMEOUT_SECONDS = 10
BASE_DIR = Path(__file__).resolve().parent
CREDENTIALS_DIR = BASE_DIR / "credentials"
CLIENT_SECRET_FILE = CREDENTIALS_DIR / "credentials.json"
TOKEN_FILE = CREDENTIALS_DIR / "token.pickle"
SHARED_SERVICE_TOKEN_FILE = BASE_DIR / ".notification-service-token"
# This must be configured as an environment value, not hardcoded here.
SENDER = os.getenv("GMAIL_SENDER", "").strip()
TFA_CODE_TTL_SECONDS = int(os.getenv("TFA_CODE_TTL_SECONDS", "300"))
TFA_MAX_ATTEMPTS = int(os.getenv("TFA_MAX_ATTEMPTS", "5"))
LOCAL_SECRET_FILE = BASE_DIR / ".tfa_hash_secret"
TFA_HASH_SECRET = os.getenv("TFA_HASH_SECRET")

if not SENDER:
    logger.warning(
        "GMAIL_SENDER is not configured; Gmail message delivery is unavailable"
    )
if not CLIENT_SECRET_FILE.is_file() and not TOKEN_FILE.is_file():
    logger.warning(
        "Gmail OAuth is not configured; provide credentials/credentials.json "
        "and authorize the Gmail send scope"
    )


def _get_or_create_shared_service_token() -> str:
    file_descriptor, temporary_path = tempfile.mkstemp(
        prefix=".notification-service-token-",
        dir=SHARED_SERVICE_TOKEN_FILE.parent,
    )
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as token_file:
            generated_token = secrets.token_urlsafe(32)
            token_file.write(generated_token)
            token_file.flush()
            os.fsync(token_file.fileno())
        try:
            os.link(temporary_path, SHARED_SERVICE_TOKEN_FILE)
        except FileExistsError:
            pass
    finally:
        os.unlink(temporary_path)

    token = SHARED_SERVICE_TOKEN_FILE.read_text(encoding="utf-8").strip()
    if not token:
        raise RuntimeError("The local shared service-token file is empty")
    return token


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    if not os.getenv("SERVICE_TOKEN", "").strip():
        _get_or_create_shared_service_token()
        logger.info("Local shared service-token source is ready")
    yield


if not TFA_HASH_SECRET:
    if LOCAL_SECRET_FILE.exists():
        TFA_HASH_SECRET = LOCAL_SECRET_FILE.read_text(encoding="utf-8").strip()
    else:
        TFA_HASH_SECRET = secrets.token_urlsafe(32)
        LOCAL_SECRET_FILE.write_text(TFA_HASH_SECRET, encoding="utf-8")
        print(
            "Advertencia: se generó una clave 2FA local. "
            "Configura TFA_HASH_SECRET en producción."
        )

app = FastAPI(title="Servicio de notificaciones", lifespan=lifespan)


class EmailRequest(BaseModel):
    to: str = Field(..., min_length=3, description="Correo del destinatario")
    text: str = Field(..., min_length=1, description="Texto del correo")


class TwoFactorRequest(BaseModel):
    email: str = Field(..., min_length=3, description="Correo del usuario")


class TwoFactorVerification(BaseModel):
    email: str = Field(..., min_length=3, description="Correo del usuario")
    challenge_id: str = Field(..., min_length=1)
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


class PasswordRecoveryRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    to: str = Field(..., min_length=3, description="Correo del destinatario")
    recovery_url: str = Field(..., alias="recoveryUrl", min_length=1)


class MatchEventRecipient(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    user_id: int | None = Field(default=None, alias="userId")
    email: str = Field(..., min_length=3, description="Correo del destinatario")


class MatchEventEmailRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    event_type: str = Field(..., min_length=1, alias="eventType")
    match_id: int = Field(..., alias="matchId")
    recipients: list[MatchEventRecipient] = Field(default_factory=list)
    context: dict[str, Any] = Field(default_factory=dict)


@dataclass
class TwoFactorChallenge:
    email: str
    code_hash: str
    expires_at: float
    attempts: int = 0


_challenges: dict[str, TwoFactorChallenge] = {}


def _configured_service_token() -> str:
    environment_token = os.getenv("SERVICE_TOKEN", "").strip()
    if environment_token:
        return environment_token

    try:
        return SHARED_SERVICE_TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def require_service_token(x_service_token: str | None) -> None:
    configured_token = _configured_service_token()
    if (
        not x_service_token
        or not configured_token
        or not secrets.compare_digest(
            x_service_token.encode("utf-8"), configured_token.encode("utf-8")
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credencial de servicio inválida",
        )


def _hash_code(challenge_id: str, email: str, code: str) -> str:
    value = f"{challenge_id}:{email.strip().lower()}:{code}".encode("utf-8")
    return hmac.new(TFA_HASH_SECRET.encode("utf-8"), value, hashlib.sha256).hexdigest()


def _remove_expired_challenges() -> None:
    now = time.time()
    for challenge_id, challenge in list(_challenges.items()):
        if challenge.expires_at <= now:
            del _challenges[challenge_id]


def _send_message(message: dict[str, str]) -> str:
    try:
        gmail_service = get_gmail_service()
    except Exception as error:
        logger.error(
            "Gmail authentication/client initialization failed (%s)",
            type(error).__name__,
        )
        raise

    try:
        return (
            gmail_service.users()
            .messages()
            .send(userId="me", body=message)
            .execute()["id"]
        )
    except Exception as error:
        logger.error(
            "Gmail API message submission failed (%s)",
            type(error).__name__,
        )
        raise


def request_two_factor_code(request: TwoFactorRequest) -> dict[str, int | str]:
    _remove_expired_challenges()
    challenge_id = secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(1_000_000):06d}"
    email = request.email.strip().lower()
    expires_at = time.time() + TFA_CODE_TTL_SECONDS
    _challenges[challenge_id] = TwoFactorChallenge(
        email=email,
        code_hash=_hash_code(challenge_id, email, code),
        expires_at=expires_at,
    )
    expires_in_minutes = TFA_CODE_TTL_SECONDS // 60
    plain_text = (
        f"Tu código de verificación es: {code}\n"
        f"Este código vence en {expires_in_minutes} minutos."
    )
    html_text = f"""
    <html>
      <body style="margin:0;background-color:#f4f7fb;font-family:Arial,sans-serif;color:#172033;">
        <div style="max-width:560px;margin:32px auto;padding:0 16px;">
          <div style="background-color:#173b70;padding:24px;text-align:center;border-radius:12px 12px 0 0;">
            <h1 style="margin:0;color:#ffffff;font-size:24px;">Verificación de inicio de sesión</h1>
          </div>
          <div style="background-color:#ffffff;padding:32px;text-align:center;border-radius:0 0 12px 12px;">
            <p style="font-size:16px;margin:0 0 20px;">Usa este código para continuar:</p>
            <div style="display:inline-block;padding:16px 28px;border:2px solid #2f80ed;border-radius:10px;background-color:#eef5ff;">
              <span style="font-size:36px;font-weight:bold;letter-spacing:8px;color:#173b70;">{code}</span>
            </div>
            <p style="font-size:14px;color:#5d6878;margin:24px 0 0;">
              Este código vence en <strong>{expires_in_minutes} minutos</strong>.
            </p>
            <p style="font-size:13px;color:#7a8492;margin:20px 0 0;">
              Si no solicitaste este código, puedes ignorar este mensaje.
            </p>
          </div>
        </div>
      </body>
    </html>
    """
    message = create_message(
        SENDER,
        email,
        plain_text,
        html=html_text,
        subject="Tu código de verificación",
    )
    try:
        _send_message(message)
    except Exception as error:
        _challenges.pop(challenge_id, None)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No fue posible enviar el código de verificación",
        ) from error

    return {
        "challenge_id": challenge_id,
        "expires_in": TFA_CODE_TTL_SECONDS,
    }


def verify_two_factor_code(request: TwoFactorVerification) -> dict[str, bool]:
    _remove_expired_challenges()
    challenge = _challenges.get(request.challenge_id)
    email = request.email.strip().lower()
    if not challenge or challenge.email != email:
        raise HTTPException(status_code=400, detail="Código inválido o expirado")

    challenge.attempts += 1
    expected_hash = _hash_code(request.challenge_id, email, request.code)
    if not hmac.compare_digest(challenge.code_hash, expected_hash):
        if challenge.attempts >= TFA_MAX_ATTEMPTS:
            del _challenges[request.challenge_id]
        raise HTTPException(status_code=400, detail="Código inválido o expirado")

    del _challenges[request.challenge_id]
    return {"verified": True}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/2fa/request", status_code=status.HTTP_202_ACCEPTED)
def request_two_factor(request: TwoFactorRequest) -> dict[str, int | str]:
    return request_two_factor_code(request)


@app.post("/2fa/verify")
def verify_two_factor(request: TwoFactorVerification) -> dict[str, bool]:
    return verify_two_factor_code(request)


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _context_value(context: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = context.get(key)
        if value is not None and value != "":
            return value
    return None


def _team_label(context: dict[str, Any], name_keys: tuple[str, ...], id_keys: tuple[str, ...], fallback: str) -> str:
    name = _context_value(context, *name_keys)
    if name is not None:
        return str(name)
    team_id = _context_value(context, *id_keys)
    if team_id is not None:
        return f"Equipo {team_id}"
    return fallback


def _build_match_event_content(
    event_type: str, match_id: int, context: dict[str, Any]
) -> tuple[str, str, str]:
    safe_match_id = html.escape(str(match_id), quote=True)
    home = html.escape(_team_label(context, ("homeTeamName", "homeTeam", "home_team"), ("homeTeamId", "home_team_id"), "Equipo local"), quote=True)
    away = html.escape(_team_label(context, ("awayTeamName", "awayTeam", "away_team"), ("awayTeamId", "away_team_id"), "Equipo visitante"), quote=True)

    if event_type == "MATCH_CREATED":
        subject = f"Partido programado: {home} vs {away}"
        text = (
            f"Se programo un nuevo partido.\n\n"
            f"Partido: {match_id}\n"
            f"Local: {home}\n"
            f"Visitante: {away}\n"
        )
        body = f"""
    <html>
      <body style="font-family:Arial,sans-serif;color:#172033;">
        <h1>Partido programado</h1>
        <p>Se programo un nuevo partido.</p>
        <p><strong>Partido:</strong> {safe_match_id}</p>
        <p><strong>Local:</strong> {home}</p>
        <p><strong>Visitante:</strong> {away}</p>
      </body>
    </html>
    """
        return subject, text, body

    if event_type == "ANNOTATION_REGISTERED":
        annotation = _context_value(
            context, "annotationText", "annotation_text"
        ) or _context_value(context, "annotationId", "annotation_id") or "N/D"
        safe_annotation = html.escape(str(annotation), quote=True)
        subject = f"Anotacion en {home} vs {away}"
        text = (
            f"Se registro una anotacion en el partido.\n\n"
            f"Partido: {match_id}\n"
            f"Equipos: {home} vs {away}\n"
            f"Anotacion: {annotation}\n"
        )
        body = f"""
    <html>
      <body style="font-family:Arial,sans-serif;color:#172033;">
        <h1>Anotacion registrada</h1>
        <p>Se registro una anotacion en el partido.</p>
        <p><strong>Partido:</strong> {safe_match_id}</p>
        <p><strong>Equipos:</strong> {home} vs {away}</p>
        <p><strong>Anotacion:</strong> {safe_annotation}</p>
      </body>
    </html>
    """
        return subject, text, body

    home_score = _context_value(context, "homeScore", "home_score")
    away_score = _context_value(context, "awayScore", "away_score")
    if home_score is not None and away_score is not None:
        score = f"{home} {home_score} - {away_score} {away}"
    else:
        score = str(_context_value(context, "score", "result") or "N/D")
    safe_score = html.escape(score, quote=True)
    subject = f"Resultado final: {home} vs {away}"
    text = (
        f"Se registro el resultado final del partido.\n\n"
        f"Partido: {match_id}\n"
        f"Resultado: {score}\n"
    )
    body = f"""
    <html>
      <body style="font-family:Arial,sans-serif;color:#172033;">
        <h1>Resultado final registrado</h1>
        <p>Se registro el resultado final del partido.</p>
        <p><strong>Partido:</strong> {safe_match_id}</p>
        <p><strong>Resultado:</strong> {safe_score}</p>
      </body>
    </html>
    """
    return subject, text, body


@app.post("/internal/email/password-recovery", status_code=status.HTTP_202_ACCEPTED)
def send_password_recovery_email(
    request: PasswordRecoveryRequest,
    service_token: str | None = Header(default=None, alias="X-Service-Token"),
) -> dict[str, str]:
    logger.info("Password recovery request received")
    require_service_token(service_token)
    logger.info("Password recovery service credential accepted")

    if not SENDER:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Servicio de correo no configurado",
        )

    safe_recovery_url = html.escape(request.recovery_url, quote=True)
    plain_text = (
        "Recibimos una solicitud para restablecer tu contraseña.\n\n"
        f"Usa este enlace para continuar: {request.recovery_url}\n\n"
        "Si no solicitaste este cambio, puedes ignorar este mensaje."
    )
    html_text = f"""
    <html>
      <body style="font-family:Arial,sans-serif;color:#172033;">
        <h1>Restablecer contraseña</h1>
        <p>Recibimos una solicitud para restablecer tu contraseña.</p>
        <p><a href="{safe_recovery_url}">Continuar con el restablecimiento</a></p>
        <p>Si no solicitaste este cambio, puedes ignorar este mensaje.</p>
      </body>
    </html>
    """
    message = create_message(
        SENDER,
        request.to,
        plain_text,
        html=html_text,
        subject="Recuperación de contraseña",
    )
    try:
        _send_message(message)
    except Exception as error:
        logger.error(
            "Password recovery email submission failed (%s)",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No fue posible enviar el correo de recuperación",
        ) from None

    logger.info("Gmail API accepted password recovery message")
    return {"message": "Gmail API accepted password recovery message"}


@app.post("/internal/email/match-event", status_code=status.HTTP_202_ACCEPTED)
def send_match_event_email(
    request: MatchEventEmailRequest,
    service_token: str | None = Header(default=None, alias="X-Service-Token"),
) -> dict[str, int]:
    require_service_token(service_token)

    allowed_event_types = {
        "MATCH_CREATED",
        "ANNOTATION_REGISTERED",
        "MATCH_RESULT_REGISTERED",
    }
    if request.event_type not in allowed_event_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tipo de evento no soportado",
        )

    seen: set[str] = set()
    recipients: list[str] = []
    for recipient in request.recipients:
        email = _normalize_email(recipient.email)
        if not email or email in seen or "@" not in email:
            continue
        seen.add(email)
        recipients.append(email)

    if not SENDER:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Servicio de correo no configurado",
        )

    subject, text, html_text = _build_match_event_content(
        request.event_type, request.match_id, request.context
    )

    accepted = 0
    for email in recipients:
        message = create_message(
            SENDER,
            email,
            text,
            html=html_text,
            subject=subject,
        )
        try:
            _send_message(message)
            accepted += 1
        except Exception as error:
            logger.error(
                "Match event email submission failed (%s)",
                type(error).__name__,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="No fue posible enviar la notificación",
            ) from None

    return {"accepted": accepted}


def authenticate_gmail():
    credentials = None

    if TOKEN_FILE.exists():
        with TOKEN_FILE.open("rb") as token:
            credentials = pickle.load(token)

    if not credentials or not credentials.valid:
        if credentials and credentials.expired and credentials.refresh_token:
            credentials.refresh(
                partial(Request(), timeout=GMAIL_HTTP_TIMEOUT_SECONDS)
            )
        else:
            if not CLIENT_SECRET_FILE.exists():
                raise FileNotFoundError(
                    "Gmail OAuth is not configured: provide "
                    "credentials/credentials.json and authorize the Gmail send scope"
                )
            flow = InstalledAppFlow.from_client_secrets_file(
                str(CLIENT_SECRET_FILE), SCOPES
            )
            credentials = flow.run_local_server(port=0)

        CREDENTIALS_DIR.mkdir(exist_ok=True)
        with TOKEN_FILE.open("wb") as token:
            pickle.dump(credentials, token)

    return credentials


@lru_cache(maxsize=1)
def get_gmail_service() -> Resource:
    credentials = authenticate_gmail()
    http = AuthorizedHttp(
        credentials,
        http=httplib2.Http(timeout=GMAIL_HTTP_TIMEOUT_SECONDS),
    )
    return build(
        "gmail",
        "v1",
        http=http,
        cache_discovery=False,
    )


def create_message(
    sender: str,
    recipient: str,
    text: str,
    html: str | None = None,
    subject: str = "Notificación",
) -> dict[str, str]:
    if html:
        message = MIMEMultipart("alternative")
        message.attach(MIMEText(text, "plain", "utf-8"))
        message.attach(MIMEText(html, "html", "utf-8"))
    else:
        message = MIMEText(text, "plain", "utf-8")
    message["to"] = recipient
    message["from"] = sender
    message["subject"] = subject
    raw_message = base64.urlsafe_b64encode(message.as_bytes())
    return {"raw": raw_message.decode("utf-8")}


@app.post("/send-email")
def send_email(request: EmailRequest):
    message = create_message(SENDER, request.to, request.text)

    try:
        message_id = _send_message(message)
    except Exception as error:
        raise HTTPException(
            status_code=500, detail="No fue posible enviar el correo"
        ) from error

    return {"message": "Correo enviado correctamente", "id": message_id}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
