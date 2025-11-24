package org.example.services;

import org.example.entities.Role;
import org.example.entities.User;
import org.example.repositories.RoleRepository;
import org.example.repositories.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Service;
import java.util.UUID;

import java.util.HashSet;

@Service
public class UserService {
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;

    public UserService(UserRepository userRepository, RoleRepository roleRepository) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
    }

    public User getOrCreateUserFromOAuth(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            throw new IllegalArgumentException("Authentication is required");
        }

        if (!(authentication instanceof OAuth2AuthenticationToken oauthToken)) {
            throw new IllegalArgumentException("Invalid authentication type, OAuth2 expected");
        }

        String provider = oauthToken.getAuthorizedClientRegistrationId(); // e.g., github or google
        String email = oauthToken.getPrincipal().getAttribute("email");
        String login = oauthToken.getPrincipal().getAttribute("login"); // GitHub
        String name = oauthToken.getPrincipal().getAttribute("name"); // Googles

        // Proveedor ID único (GitHub usa "id", Google usa "sub")
        String providerId = switch (provider) {
            case "github" -> String.valueOf((Object) oauthToken.getPrincipal().getAttribute("id"));
            case "google" -> oauthToken.getPrincipal().getAttribute("sub");
            default -> UUID.randomUUID().toString(); // fallback por si falla
        };

        // Username visual
        String username = switch (provider) {
            case "github" -> login != null ? login : "github_user_" + providerId;
            case "google" -> name != null ? name.replaceAll("\\s+", "") : "google_user_" + providerId;
            default -> "oauth_user_" + providerId;
        };

        // Si email viene nulo, generamos uno falso con el ID
        String finalEmail = (email != null) ? email : "oauth_" + provider + "_" + providerId + "@fake.local";

        return userRepository.findByEmail(finalEmail).orElseGet(() -> {
            User user = new User();
            user.setEmail(finalEmail); // siempre seguro y único
            user.setUsername(username); // visual
            user.setPassword(""); // auth externa
            user.setEnabled(true);
            user.setIsLocalAuthEnabled(false);

            Role role = roleRepository.findByName("ROLE_USER").orElseGet(() -> {
                Role newRole = new Role();
                newRole.setName("ROLE_USER");
                return roleRepository.save(newRole);
            });

            user.setRoles(new HashSet<>());
            user.getRoles().add(role);

            return userRepository.save(user);
        });
    }
}
