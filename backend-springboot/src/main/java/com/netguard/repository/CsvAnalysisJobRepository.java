package com.netguard.repository;

import com.netguard.entity.CsvAnalysisJob;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface CsvAnalysisJobRepository extends MongoRepository<CsvAnalysisJob, String> {
    List<CsvAnalysisJob> findTop20ByOrderByCreatedAtDesc();
}