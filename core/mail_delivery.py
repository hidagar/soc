"""Encrypted SendGrid Web API configuration for customer mail."""

import json
import os
from urllib import error, request

from cryptography.fernet import InvalidToken
from .branding import get as brand
from .models import MailSettings
from .keyring import multifernet


class MailConfigurationError(Exception):
    pass


class MailDeliveryError(Exception):
    pass


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fernet():
    value = os.environ.get("SOC_PORTAL_MAIL_KEY", "")
    if not value:
        raise MailConfigurationError("Falta la clave de cifrado del correo.")
    try:
        return multifernet(value)
    except (ValueError, UnicodeError) as exc:
        raise MailConfigurationError("La clave de cifrado del correo no es válida.") from exc


def encrypt_sendgrid_key(value):
    value = value.strip()
    if not value or any(char in value for char in "\r\n\t "):
        raise MailConfigurationError("La clave API de SendGrid no es válida.")
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_sendgrid_key(value):
    if not value:
        raise MailConfigurationError("Falta la clave API de SendGrid.")
    try:
        return _fernet().decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError, ValueError) as exc:
        raise MailConfigurationError("No se puede leer la clave API de SendGrid guardada.") from exc


def send_via_sendgrid(config, recipient, subject, plain, html, *, copy_to="", delivery_context=None, reply_to=None):
    from .demo import outgoing_blocked
    if outgoing_blocked():
        raise MailConfigurationError("Instalación de demostración: no se envían correos.")
    base = {
        MailSettings.Region.GLOBAL: "https://api.sendgrid.com",
        MailSettings.Region.EU: "https://api.eu.sendgrid.com",
    }.get(config.region)
    if not base:
        raise MailConfigurationError("La región de SendGrid no es válida.")
    payload = {
        "personalizations": [{"to": [{"email": recipient}]}],
        "from": {"email": config.from_email, "name": f"{brand().name} · {brand().product_name}"},
        "subject": subject,
        "content": [
            {"type": "text/plain", "value": plain},
            {"type": "text/html", "value": html},
        ],
    }
    reply = config.reply_to_email if reply_to is None else reply_to
    if reply:
        payload["reply_to"] = {"email": reply}
    if copy_to and copy_to.casefold() != recipient.casefold():
        payload["personalizations"][0]["bcc"] = [{"email": copy_to}]
    payload["tracking_settings"] = {"click_tracking": {"enable": False, "enable_text": False}, "open_tracking": {"enable": False}}
    api_key = decrypt_sendgrid_key(config.encrypted_api_key)
    dispatch=None
    if delivery_context:
        import uuid
        from .models import MailDispatch
        dispatch=MailDispatch.objects.create(token=uuid.uuid4(),recipient=recipient,**delivery_context)
        payload['personalizations'][0]['custom_args']={'soc_dispatch':str(dispatch.token)}
    outgoing = request.Request(
        base + "/v3/mail/send",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with request.build_opener(_NoRedirect()).open(outgoing, timeout=20) as response:
            if response.status != 202:
                if dispatch:MailDispatch.objects.filter(pk=dispatch.pk,status='sending').update(status='failed')
                raise MailDeliveryError(f"SendGrid respondió HTTP {response.status}.")
            message_id=str(response.headers.get("X-Message-Id") or "")[:180]
            if dispatch:
                MailDispatch.objects.filter(pk=dispatch.pk).update(provider_id=message_id)
                MailDispatch.objects.filter(pk=dispatch.pk,status='sending').update(status='accepted')
            return message_id
    except error.HTTPError as exc:
        if dispatch:MailDispatch.objects.filter(pk=dispatch.pk,status='sending').update(status='failed')
        raise MailDeliveryError(f"SendGrid rechazó el correo: HTTP {exc.code}.") from exc
    except (error.URLError, TimeoutError, OSError) as exc:
        if dispatch:MailDispatch.objects.filter(pk=dispatch.pk,status='sending').update(status='uncertain')
        raise MailDeliveryError("No se pudo conectar con la API de SendGrid.") from exc


def send_test_email(config, recipient):
    return send_via_sendgrid(
        config, recipient, f"Prueba de correo · {brand().product_name}",
        f"Esta es una prueba del envío de informes del {brand().product_name}. No contiene datos de clientes.",
        f"<p>Esta es una prueba del envío de informes del {brand().product_name}. No contiene datos de clientes.</p>",
    )


def send_customer_email(recipient, subject, plain, html, *, report_copy=False, delivery_context=None):
    """Envía con la cuenta de la empresa del cliente (`delivery_context['client']`) o de la empresa activa.

    Una empresa sin cuenta propia usa la de la plataforma con su marca, pero sin la copia oculta de la plataforma y
    con respuesta a su propio correo de soporte: lo que envía una empresa no llega a otra.
    """
    from .tenancy import active_tenant, client_tenant, is_platform, mail_config, using
    client = (delivery_context or {}).get("client")
    tenant = client_tenant(client) if client is not None else active_tenant.get()
    with using(tenant):
        config = mail_config(tenant)
        if not config or not config.enabled or not config.last_test_ok:
            raise MailConfigurationError("El correo del SOC no está configurado y probado.")
        borrowed = not is_platform(tenant) and config.tenant_id != tenant.pk
        copy_to = "" if borrowed or not report_copy else config.report_copy_email
        reply_to = (brand().support_email or "") if borrowed else None
        return send_via_sendgrid(config, recipient, subject, plain, html, copy_to=copy_to, delivery_context=delivery_context,
                                 reply_to=reply_to)


def send_report_email(recipient, subject, plain, html, *, report=None):
    context={'report':report,'client':report.client,'kind':'report'} if report else None
    return send_customer_email(recipient, subject, plain, html, report_copy=True,delivery_context=context)
