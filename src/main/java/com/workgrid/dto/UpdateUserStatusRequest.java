package com.workgrid.dto;

import com.workgrid.enums.UserStatus;
import jakarta.validation.constraints.NotNull;

public record UpdateUserStatusRequest(
        @NotNull(message = "User status is required.")
        UserStatus status
) {
}
