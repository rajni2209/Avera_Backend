package com.avera.common.api;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;

@Component
public class ClientAddressResolver {

    public InetAddress requireLoopback(
            HttpServletRequest request
    ) {

        String remoteAddress = request.getRemoteAddr();

        if (remoteAddress == null
                || remoteAddress.isBlank()) {

            throw accessDenied();
        }

        try {

            InetAddress address =
                    InetAddress.getByName(remoteAddress);

            if (!address.isLoopbackAddress()) {

                throw accessDenied();
            }

            return address;

        } catch (UnknownHostException ex) {

            throw accessDenied();
        }
    }


    private AveraException accessDenied() {

        return new AveraException(

                AveraException.Kind.FORBIDDEN,

                "LOCAL_AUTH_ACCESS_REQUIRED",

                "This authentication endpoint is available "
                        + "only for local development."
        );
    }
}