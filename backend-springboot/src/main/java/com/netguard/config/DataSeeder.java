package com.netguard.config;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.netguard.entity.ModelMetric;
import com.netguard.entity.User;
import com.netguard.repository.ModelMetricRepository;
import com.netguard.repository.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

@Component
public class DataSeeder implements CommandLineRunner {

    private final UserRepository userRepository;
    private final ModelMetricRepository modelMetricRepository;
    private final PasswordEncoder passwordEncoder;
    private final ObjectMapper objectMapper;

    public DataSeeder(
            UserRepository userRepository,
            ModelMetricRepository modelMetricRepository,
            PasswordEncoder passwordEncoder,
            ObjectMapper objectMapper) {
        this.userRepository = userRepository;
        this.modelMetricRepository = modelMetricRepository;
        this.passwordEncoder = passwordEncoder;
        this.objectMapper = objectMapper;
    }

    @Override
    public void run(String... args) {
        // 1. Seed default ADMIN user
        if (!userRepository.existsByUsername("admin")) {
            User admin = new User("admin", passwordEncoder.encode("admin123"), "ADMIN");
            userRepository.save(admin);
            System.out.println("[DataSeeder] Created default admin user (admin / admin123)");
        }

        // 2. Import model_metrics.json from ml-service/artifacts into MongoDB
        Path metricsPath = Paths.get("..", "ml-service", "artifacts", "model_metrics.json").normalize();
        if (Files.exists(metricsPath)) {
            try {
                List<ModelMetric> metrics = objectMapper.readValue(
                        metricsPath.toFile(),
                        new TypeReference<List<ModelMetric>>() {}
                );
                for (ModelMetric metric : metrics) {
                    modelMetricRepository.findByModelName(metric.getModelName())
                            .ifPresent(existing -> metric.setId(existing.getId()));
                    modelMetricRepository.save(metric);
                }
                System.out.println("[DataSeeder] Synced " + metrics.size() + " model metrics into MongoDB.");
            } catch (Exception ex) {
                System.out.println("[DataSeeder] Could not load model_metrics.json: " + ex.getMessage());
            }
        }
    }
}