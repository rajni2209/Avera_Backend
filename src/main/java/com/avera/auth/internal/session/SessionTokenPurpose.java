package com.avera.auth.internal.session;

public enum SessionTokenPurpose {

    REFRESH("avrt_"),

    SESSION_SELECTION("avst_");


    private final String prefix;


    SessionTokenPurpose(String prefix) {

        this.prefix = prefix;
    }


    public String getPrefix() {

        return prefix;
    }
}