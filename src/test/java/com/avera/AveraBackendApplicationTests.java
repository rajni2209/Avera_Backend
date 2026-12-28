package com.avera;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;

import static org.junit.jupiter.api.Assertions.assertEquals;

@SpringBootTest
@ActiveProfiles("test")
class AveraBackendApplicationTests {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void contextLoads() {
    }

    @Test
    void connectsToTestDatabase() {

        assertEquals(
                "avera_test",
                jdbcTemplate.queryForObject(
                        "SELECT current_database()",
                        String.class
                )
        );
    }

    @Test
    void connectsWithTestUser() {

        assertEquals(
                "avera_test_user",
                jdbcTemplate.queryForObject(
                        "SELECT current_user",
                        String.class
                )
        );
    }

    @Test
    void verifiesFoundationMigration() {

        assertEquals(
                Boolean.TRUE,
                jdbcTemplate.queryForObject(
                        """
                        SELECT success
                        FROM public.flyway_schema_history
                        WHERE version = '1'
                        """,
                        Boolean.class
                )
        );
    }
}