@ApplicationModule(
        displayName = "Customer Management",
        allowedDependencies = {
                "common :: api",
                "auth :: api"
        }
)
package com.avera.customer;

import org.springframework.modulith.ApplicationModule;