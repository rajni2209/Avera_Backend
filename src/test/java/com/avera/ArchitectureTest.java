package com.avera;

import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;
import org.springframework.modulith.docs.Documenter;

public class ArchitectureTest {
    private final ApplicationModules modules =
            ApplicationModules.of(AveraBackendApplication.class);

    @Test
    void verifiesModuleBoundaries() {
        modules.verify();
    }

    @Test
    void displaysApplicationModules() {
        modules.forEach(System.out::println);
    }

    @Test
    void generatesModuleDocumentation() {

        new Documenter(modules)
                .writeDocumentation()
                .writeAggregatingDocument();
    }
}
