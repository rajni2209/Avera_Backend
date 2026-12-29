package com.avera.auth.api;

import java.util.Set;
import java.util.UUID;

public interface AuthorizationQuery {

    Set<String> findBasePermissions(UUID identityId);
}