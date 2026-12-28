package com.avera.common.internal.web;


import com.avera.common.api.AveraException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.*;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Logger log =
            LoggerFactory.getLogger(GlobalExceptionHandler.class);


    @ExceptionHandler(AveraException.class)
    public ResponseEntity<ProblemDetail> handelAveraException(AveraException exception){
        HttpStatus status = switch (exception.getKind()){
            case BAD_REQUEST -> HttpStatus.BAD_REQUEST;
            case CONFLICT -> HttpStatus.CONFLICT;
            case FORBIDDEN -> HttpStatus.FORBIDDEN;
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            case UNPROCESSABLE_ENTITY -> HttpStatus.valueOf(422);
        };
        ProblemDetail problem = createProblem(
                status,
                exception.getCode(),
                exception.getMessage()
        );
        return ResponseEntity.status(status).body(problem);
    }

    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(
            MethodArgumentNotValidException ex,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request
    ) {
        var errors = ex.getBindingResult()
                .getFieldErrors()
                .stream()
                .map(error -> Map.of(
                        "field", error.getField(),
                        "message", "Invalid field value"
                ))
                .toList();

        ProblemDetail problem = createProblem(
                HttpStatus.BAD_REQUEST,
                "VALIDATION_FAILED",
                "Request validation failed."
        );
        problem.setProperty("errors", errors);

        return handleExceptionInternal(
                ex, problem, headers, status, request
        );
    }


    @Override
    protected ResponseEntity<Object> handleHttpMessageNotReadable(
            HttpMessageNotReadableException ex,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request
    ) {
        ProblemDetail problem = createProblem(
                HttpStatus.BAD_REQUEST,
                "MALFORMED_REQUEST",
                "Request body is missing or malformed."
        );

        return handleExceptionInternal(
                ex, problem, headers, status, request
        );
    }

    // Standard Spring MVC exceptions
    @Override
    protected ResponseEntity<Object> createResponseEntity(
            Object body,
            HttpHeaders headers,
            HttpStatusCode status,
            WebRequest request
    ) {
        if (body instanceof ProblemDetail problem) {
            if (problem.getProperties() == null
                    || !problem.getProperties()
                    .containsKey("code")) {

                problem.setProperty(
                        "code", "HTTP_" + status.value()
                );
            }
            if (status.is5xxServerError()) {
                problem.setDetail(
                        "An unexpected error occurred."
                );
            }
            addRequestId(problem);
        }
        return super.createResponseEntity(
                body, headers, status, request
        );
    }


    // Unexpected exceptions
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetail> handleUnexpectedException(
            Exception ex
    ) {
        log.error("Unexpected application error", ex);

        ProblemDetail problem = createProblem(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "INTERNAL_SERVER_ERROR",
                "An unexpected error occurred."
        );

        return ResponseEntity.internalServerError()
                .body(problem);
    }


    private ProblemDetail createProblem(
            HttpStatus status,
            String code,
            String detail
    ){
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status,detail);
        problem.setProperty("code" , code);
        addRequestId(problem);

        return problem;
    }

    private void addRequestId(ProblemDetail problem){
        String requestID = MDC.get(RequestCorrelationFilter.REQUEST_ID_KEY);
        if (requestID != null){
            problem.setProperty("requestID" , requestID);
        }
    }

}
