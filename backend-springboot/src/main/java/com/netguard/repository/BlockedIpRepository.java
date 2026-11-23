package com.netguard.repository;

import com.netguard.entity.BlockedIp;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;
import java.util.Optional;

public interface BlockedIpRepository extends MongoRepository<BlockedIp, String> {
    Optional<BlockedIp> findByIpAddress(String ipAddress);
    List<BlockedIp> findAllByOrderByBlockedAtDesc();
    long countByStatus(String status);
}