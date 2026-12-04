package com.workgrid.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record CreateUserRequest(
        @NotBlank(message = "First name is required.")
        @Size(max = 100, message = "First name must not exceed 100 characters.")
        String firstName,

        @NotBlank(message = "Last name is required.")
        @Size(max = 100, message = "Last name must not exceed 100 characters.")
        String lastName,

        @NotBlank(message = "Email is required.")
        @Email(message = "Please provide a valid email address.")
        @Size(max = 150, message = "Email must not exceed 150 characters.")
        String email,

        @NotBlank(message = "Password is required.")
        @Size(min = 12, max = 72, message = "Password must be between 12 and 72 characters.")
        String password,

        @Size(max = 20, message = "Phone number must not exceed 20 characters.")
        @Pattern(regexp = "^$|^(?=.*\\d)[+]?[0-9\\s()-]{7,20}$", message = "Please provide a valid phone number.")
        String phone,

        @Size(max = 255, message = "Profile image must not exceed 255 characters.")
        String profileImage
) {
}
