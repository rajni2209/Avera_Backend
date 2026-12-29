package com.avera.auth.internal.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.io.Serializable;
import java.util.UUID;

@Embeddable
@Getter
@EqualsAndHashCode
@AllArgsConstructor
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class IdentityRoleId implements Serializable {

    private static final long serialVersionUID = 1L;

    @Column(name = "identity_id")
    private UUID identityId;

    @Column(name = "role_id")
    private UUID roleId;
}