package com.avera.auth.internal.sms;

public interface SmsSender {

    /**
     * Submits an OTP message for delivery.
     *
     * ACCEPTED does not guarantee handset delivery.
     * Ambiguous provider outcomes must return UNKNOWN.
     * Implementations must not log plaintext OTPs.
     */
    SmsDeliveryResult send(SmsMessage message);
}