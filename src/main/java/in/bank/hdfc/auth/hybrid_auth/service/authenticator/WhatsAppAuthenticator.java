package in.bank.hdfc.auth.hybrid_auth.service.authenticator;

import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import in.bank.hdfc.auth.hybrid_auth.service.whatsapp.WhatsAppService;
import in.bank.hdfc.auth.hybrid_auth.service.auth.AuthSessionService;
import org.springframework.stereotype.Component;

@Component
public class WhatsAppAuthenticator implements Authenticator {

    private final WhatsAppService whatsAppService;
    private final AuthSessionService sessionService;

    public WhatsAppAuthenticator(
            WhatsAppService whatsAppService,
            AuthSessionService sessionService
    ) {
        this.whatsAppService = whatsAppService;
        this.sessionService = sessionService;
    }

    /* ============================================================
       TYPE
       ============================================================ */

    @Override
    public AuthType getType() {
        return AuthType.WHATSAPP;
    }

    /* ============================================================
       INIT (SEND WHATSAPP MESSAGE)
       ============================================================ */

    @Override
    public void init(AuthContext context) {

        validateInitContext(context);

        // Send WhatsApp message / trigger flow
        whatsAppService.init(context.sessionId());
    }

    /* ============================================================
       VALIDATE (INTERNAL APPROVAL)
       ============================================================ */

    @Override
    public void validate(AuthContext context) {

        // WhatsApp validation is INTERNAL (no payload required)

        if (context.clientType() != ClientType.WHATSAPP_APP) {
            throw new AuthSessionException("INVALID_CLIENT_FOR_WHATSAPP");
        }

        // Approve session via internal flow
        sessionService.approveInternal(context.sessionId());
    }

    /* ============================================================
       INTERNAL VALIDATION
       ============================================================ */

    private void validateInitContext(AuthContext context) {

        if (context.sessionId() == null) {
            throw new AuthSessionException("SESSION_ID_REQUIRED");
        }

        if (context.deviceId() == null || context.deviceId().isBlank()) {
            throw new AuthSessionException("DEVICE_ID_REQUIRED");
        }

        // WhatsApp init usually from WEB or MOBILE
        if (context.clientType() != ClientType.WEB &&
                context.clientType() != ClientType.MOBILE_APP) {
            throw new AuthSessionException("INVALID_CLIENT_FOR_WHATSAPP_INIT");
        }
    }
}