package org.example.controllers;

import org.example.dtos.AuthRequest;
import org.example.dtos.AuthResponse;
import org.example.dtos.RegisterRequest;
import org.example.entities.Role;
import org.example.entities.User;
import org.example.repositories.RoleRepository;
import org.example.repositories.UserRepository;
import org.example.security.JwtUtil;
import org.example.services.UserService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import jakarta.validation.Valid;

import java.util.HashSet;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthenticationManager authManager;
    private final JwtUtil jwtUtil;
    private final UserRepository userRepo;
    private final RoleRepository roleRepo;
    private final PasswordEncoder encoder;

    public AuthController(AuthenticationManager m, JwtUtil j, UserRepository ur, RoleRepository rr,
            PasswordEncoder pe, UserService us) {
        this.authManager = m;
        this.jwtUtil = j;
        this.userRepo = ur;
        this.roleRepo = rr;
        this.encoder = pe;

    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@RequestBody @Valid AuthRequest r) {
        var userOpt = userRepo.findByEmail(r.email());
        if (userOpt.isPresent() && !userOpt.get().getIsLocalAuthEnabled()) {
            throw new BadCredentialsException("This account requires OAuth authentication");
        }

        var auth = authManager.authenticate(
                new UsernamePasswordAuthenticationToken(r.email(), r.password()));
        String email = auth.getName();
        var roles = auth.getAuthorities();
        String token = jwtUtil.generateToken(email, roles);
        return ResponseEntity.ok(new AuthResponse(token));

    }

    @PostMapping("/register")
    public ResponseEntity<String> register(@RequestBody @Valid RegisterRequest r) {
        if (userRepo.findByEmail(r.email()).isPresent()) {
            return ResponseEntity.badRequest().body("Email already taken");
        }
        User u = new User();
        u.setUsername(r.email().split("@")[0]);
        u.setEmail(r.email());
        u.setPassword(encoder.encode(r.password()));
        u.setEnabled(true);
        u.setIsLocalAuthEnabled(true);
        // assign default USER role
        Role role = roleRepo.findByName("ROLE_USER").orElseGet(() -> {
            Role newRole = new Role();
            newRole.setName("ROLE_USER");
            return roleRepo.save(newRole);
        });
        u.setRoles(new HashSet<>());
        u.getRoles().add(role);
        userRepo.save(u);
        return ResponseEntity.ok("User registered");
    }

}
