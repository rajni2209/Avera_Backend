package com.avera.auth.internal.sms;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import java.time.Clock;
import java.util.Objects;

@Slf4j
@RequiredArgsConstructor
public class DevelopmentSmsSender implements SmsSender {

    private final Clock clock;


    @Override
    public SmsDeliveryResult send(SmsMessage message) {

        Objects.requireNonNull(message);

        if (message.isExpired(clock.instant())) {

            return SmsDeliveryResult.REJECTED;
        }

        log.info(
                "Development SMS delivery simulated: purpose={}",
                message.purpose()
        );

        return SmsDeliveryResult.SIMULATED;
    }
}