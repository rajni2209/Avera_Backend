package com.avera.auth.internal.session;

import com.avera.auth.api.SessionTokens;

import lombok.RequiredArgsConstructor;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

@Service
@RequiredArgsConstructor
@Profile("(dev | test) & !prod")
public class SessionSelectionLoginService {

    private final SessionSelectionService selectionService;
    private final SessionTokensFactory tokensFactory;

    @Transactional(isolation = Isolation.READ_COMMITTED)
    public SessionTokens select(
            String token,
            UUID selectedSessionId
    ) {

        CreatedSession session =
                selectionService.completeSelection(
                        token,
                        selectedSessionId
                );

        return tokensFactory.from(session);
    }
}