package com.avera.auth.internal.sms;

import java.util.Objects;

public class DisabledSmsSender implements SmsSender {

    @Override
    public SmsDeliveryResult send(SmsMessage message) {

        Objects.requireNonNull(message);

        return SmsDeliveryResult.DISABLED;
    }
}