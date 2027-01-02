package com.avera.auth.internal.session;

import com.avera.common.api.AveraException;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RefreshTokenRotationService {

    private final RefreshTokenTransactionService transactionService;


    public RefreshTokenRotationService(
            RefreshTokenTransactionService transactionService
    ) {

        this.transactionService = transactionService;
    }


    @Transactional(propagation = Propagation.NEVER)
    public RefreshSessionResult rotate(
            String rawRefreshToken
    ) {

        RefreshRotationOutcome outcome =
                transactionService.execute(rawRefreshToken);

        // The database transaction has already committed.
        if (outcome.isReuseDetected()) {

            throw new AveraException(
                    AveraException.Kind.UNAUTHORIZED,
                    "INVALID_REFRESH_TOKEN",
                    "Invalid or expired refresh token."
            );
        }

        return outcome.result();
    }
}