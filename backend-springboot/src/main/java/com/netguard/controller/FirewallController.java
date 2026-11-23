package com.netguard.controller;

import com.netguard.dto.BlockIpRequest;
import com.netguard.entity.BlockedIp;
import com.netguard.service.FirewallService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/firewall")
public class FirewallController {

    private final FirewallService firewallService;

    public FirewallController(FirewallService firewallService) {
        this.firewallService = firewallService;
    }

    @GetMapping
    public ResponseEntity<List<BlockedIp>> listBlockedIps() {
        return ResponseEntity.ok(firewallService.listAll());
    }

    @PostMapping("/block")
    public ResponseEntity<Map<String, Object>> blockIp(
            @Valid @RequestBody BlockIpRequest request,
            Authentication authentication) {
        String blockedBy = authentication != null ? authentication.getName() : "admin";
        return ResponseEntity.ok(firewallService.blockIp(request.getIpAddress(), request.getReason(), blockedBy));
    }

    @DeleteMapping("/unblock/{ip}")
    public ResponseEntity<Map<String, Object>> unblockIp(@PathVariable("ip") String ip) {
        return ResponseEntity.ok(firewallService.unblockIp(ip));
    }
}
