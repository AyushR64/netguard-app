package com.netguard.repository;

import com.netguard.entity.User;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;
import java.util.Optional;

public interface UserRepository extends MongoRepository<User, String> {
    Optional<User> findByUsername(String username);
    boolean existsByUsername(String username);
    List<User> findAllByOrderByCreatedAtDesc();
    List<User> findByApprovalStatusOrderByCreatedAtDesc(String approvalStatus);
}