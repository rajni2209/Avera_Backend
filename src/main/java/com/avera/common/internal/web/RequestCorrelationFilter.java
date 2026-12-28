package com.avera.common.internal.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequestCorrelationFilter extends OncePerRequestFilter {

    public static final String REQUEST_ID_KEY = "requestId";
    public static final String REQUEST_ID_HEADER = "X-Request-Id";

    private static final Logger log =
            LoggerFactory.getLogger(RequestCorrelationFilter.class);

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String requestId = UUID.randomUUID().toString();
        String previousRequestId = MDC.get(REQUEST_ID_KEY);

        long startTime = System.nanoTime();
        MDC.put(REQUEST_ID_KEY , requestId);

        request.setAttribute(REQUEST_ID_KEY , requestId);
        response.setHeader(REQUEST_ID_HEADER , requestId);

        try {
            filterChain.doFilter(request,response);
            if (!isAsyncStarted(request)){
                long durationMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startTime);
                Object route = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
                log.info(
                        "Http request completed: method:{}, route:{}, status:{}, durationMs:{}",
                        request.getMethod(),
                        route == null ? "UNMAPPED" : route,
                        response.getStatus(),
                        durationMs
                );
            }
        }catch (IOException | ServletException | RuntimeException ex){
            log.warn("Http request processing aborted");
            throw ex;
        }finally {
            if (previousRequestId == null){
                MDC.remove(REQUEST_ID_KEY);
            }else{
                MDC.put(REQUEST_ID_KEY,previousRequestId);
            }
        }
    }
}
