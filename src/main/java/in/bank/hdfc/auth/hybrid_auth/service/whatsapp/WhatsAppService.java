package in.bank.hdfc.auth.hybrid_auth.service.whatsapp;

import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.service.auth.AuthSessionService;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.util.UUID;

@Service
public class WhatsAppService {

    private final AuthSessionService sessionService;
    private final Clock clock;

    public WhatsAppService(AuthSessionService sessionService, Clock clock) {
        this.sessionService = sessionService;
        this.clock = clock;
    }

    public void init(UUID sessionId) {

        AuthSession session = sessionService.getSessionForUpdate(sessionId);

        if (session.getAuthType() != AuthType.WHATSAPP) {
            throw new AuthSessionException("INVALID_SESSION_FOR_WHATSAPP");
        }

        if (session.isExpired(clock)) {
            session.expire(clock);
            throw new AuthSessionException("SESSION_EXPIRED");
        }

        if (!session.isPending()) {
            throw new AuthSessionException("SESSION_NOT_PENDING");
        }

        if (session.getUser() == null) {
            throw new AuthSessionException("USER_NOT_BOUND");
        }

        sendWhatsAppMessage(session);
    }

    private void sendWhatsAppMessage(AuthSession session) {
        String phone = session.getUser().getPhoneNumber();

        String message = "Approve login request for session: " + session.getSessionId();

        System.out.println("Sending WhatsApp to " + phone + ": " + message);
    }
}