package com.avera.common.api;

import lombok.Getter;

@Getter
public class AveraException extends RuntimeException {

    private final Kind kind;
    private final String code;

    public AveraException(
            Kind kind,
            String code,
            String message
    ){
        super(message);
        this.kind = kind;
        this.code = code;
    }

    public enum Kind {
        BAD_REQUEST,
        NOT_FOUND,
        CONFLICT,
        FORBIDDEN,
        UNAUTHORIZED,
        UNPROCESSABLE_ENTITY,


        TOO_MANY_REQUESTS,
        SERVICE_UNAVAILABLE
    }

}
