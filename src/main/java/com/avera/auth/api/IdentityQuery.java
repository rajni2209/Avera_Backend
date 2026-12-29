package com.avera.auth.api;

import java.util.Optional;
import java.util.UUID;

public interface IdentityQuery {

    Optional<IdentityView> findIdentity(UUID identityId);

}
