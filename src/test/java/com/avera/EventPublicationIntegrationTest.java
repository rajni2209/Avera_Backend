package com.avera;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.modulith.events.ApplicationModuleListener;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.awaitility.Awaitility.await;

@SpringBootTest
@ActiveProfiles("test")
@Import(EventPublicationIntegrationTest.TestConfig.class)
public class EventPublicationIntegrationTest {

    @Autowired
    private ApplicationEventPublisher eventPublisher;

    @Autowired
    private TransactionTemplate transactionTemplate;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void completesSuccessfulPublication() {

        UUID eventId = UUID.randomUUID();

        transactionTemplate.executeWithoutResult(status ->
                eventPublisher.publishEvent(
                        new ProbeEvent(eventId, false)
                )
        );

        await()
                .atMost(Duration.ofSeconds(15))
                .untilAsserted(() ->
                        assertEquals(
                                1,
                                countPublications(eventId, "COMPLETED")
                        )
                );
    }

    @Test
    void retainsFailedPublication() {

        UUID eventId = UUID.randomUUID();

        transactionTemplate.executeWithoutResult(status ->
                eventPublisher.publishEvent(
                        new ProbeEvent(eventId, true)
                )
        );

        await()
                .atMost(Duration.ofSeconds(15))
                .untilAsserted(() ->
                        assertEquals(
                                1,
                                countPublications(eventId, "FAILED")
                        )
                );
    }

    @Test
    void rollsBackPublicationWithBusinessTransaction() {

        UUID eventId = UUID.randomUUID();

        transactionTemplate.executeWithoutResult(status -> {

            eventPublisher.publishEvent(
                    new ProbeEvent(eventId, false)
            );

            assertEquals(1, countPublications(eventId));

            status.setRollbackOnly();
        });

        assertEquals(0, countPublications(eventId));
    }

    private int countPublications(UUID eventId, String status) {

        return jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM event_publication
                WHERE serialized_event LIKE ?
                  AND status = ?
                """,
                Integer.class,
                "%" + eventId + "%",
                status
        );
    }

    private int countPublications(UUID eventId) {

        return jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM event_publication
                WHERE serialized_event LIKE ?
                """,
                Integer.class,
                "%" + eventId + "%"
        );
    }

    public record ProbeEvent(
            UUID eventId,
            boolean shouldFail
    ) {
    }

    public static class ProbeListener {

        @ApplicationModuleListener
        public void on(ProbeEvent event) {

            if (event.shouldFail()) {
                throw new IllegalStateException(
                        "Intentional event processing failure"
                );
            }
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class TestConfig {

        @Bean
        ProbeListener probeListener() {
            return new ProbeListener();
        }
    }
}