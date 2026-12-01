package com.netguard.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.netguard.entity.BlockedIp;
import com.netguard.repository.BlockedIpRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

@Service
public class FirewallService {

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    private final BlockedIpRepository blockedIpRepository;
    private final String mlServiceUrl;
    private final HttpClient mlHttpClient;
    private final ObjectMapper objectMapper;

    public FirewallService(
            BlockedIpRepository blockedIpRepository,
            @Value("${ml.service.url:http://127.0.0.1:8000}") String mlServiceUrl
    ) {
        this.blockedIpRepository = blockedIpRepository;
        this.mlServiceUrl = mlServiceUrl.endsWith("/")
                ? mlServiceUrl.substring(0, mlServiceUrl.length() - 1)
                : mlServiceUrl;
        this.mlHttpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(3))
                .build();
        this.objectMapper = new ObjectMapper();
    }

    public List<BlockedIp> listAll() {
        return blockedIpRepository.findAllByOrderByBlockedAtDesc();
    }

    public Map<String, Object> blockIp(String ipAddress, String reason, String blockedBy) {
        String ip = validateSafeIp(ipAddress);
        String ruleName = "NetGuard_Block_" + ip.replace(".", "_");

        String osMessage = executeFirewallCommand(true, ip, ruleName);

        BlockedIp record = blockedIpRepository.findByIpAddress(ip).orElseGet(BlockedIp::new);
        record.setIpAddress(ip);
        record.setReason(reason != null && !reason.isBlank() ? reason : "Blocked via NetGuard Dashboard");
        record.setBlockedBy(blockedBy);
        record.setRuleName(ruleName);
        record.setBlockedAt(Instant.now());
        record.setStatus("BLOCKED");

        BlockedIp saved = blockedIpRepository.save(record);
        boolean mlSynced = syncBlockedIpsToMlService();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("record", saved);
        response.put("firewallMessage", osMessage);
        response.put("mlSynced", mlSynced);
        return response;
    }

    public Map<String, Object> unblockIp(String ipAddress) {
        String ip = validateSafeIp(ipAddress);
        BlockedIp record = blockedIpRepository.findByIpAddress(ip)
                .orElseThrow(() -> new IllegalArgumentException("IP not found in blocklist: " + ip));

        String ruleName = record.getRuleName() != null ? record.getRuleName() : "NetGuard_Block_" + ip.replace(".", "_");
        String osMessage = executeFirewallCommand(false, ip, ruleName);

        record.setStatus("UNBLOCKED");
        BlockedIp saved = blockedIpRepository.save(record);
        boolean mlSynced = syncBlockedIpsToMlService();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("record", saved);
        response.put("firewallMessage", osMessage);
        response.put("mlSynced", mlSynced);
        return response;
    }

    public boolean syncBlockedIpsToMlService() {
        try {
            List<String> activeBlockedIps = blockedIpRepository.findAllByOrderByBlockedAtDesc()
                    .stream()
                    .filter(entry -> "BLOCKED".equalsIgnoreCase(entry.getStatus()))
                    .map(BlockedIp::getIpAddress)
                    .filter(ip -> ip != null && !ip.isBlank())
                    .distinct()
                    .toList();

            String jsonBody = objectMapper.writeValueAsString(Map.of("blockedIps", activeBlockedIps));

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(mlServiceUrl + "/firewall/sync"))
                    .header("Content-Type", "application/json")
                    .timeout(Duration.ofSeconds(3))
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                    .build();

            HttpResponse<String> response = mlHttpClient.send(request, HttpResponse.BodyHandlers.ofString());
            return response.statusCode() >= 200 && response.statusCode() < 300;
        } catch (Exception ex) {
            System.err.println("[FirewallService] Failed to sync blocklist to ML service: " + ex.getMessage());
            return false;
        }
    }

    private String validateSafeIp(String rawIp) {
        if (rawIp == null || !IPV4_PATTERN.matcher(rawIp.trim()).matches()) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + rawIp);
        }
        String ip = rawIp.trim();
        if (ip.equals("127.0.0.1") || ip.equals("0.0.0.0")) {
            throw new IllegalArgumentException("Refusing to block loopback or wildcard address: " + ip);
        }
        try {
            String localIp = InetAddress.getLocalHost().getHostAddress();
            if (ip.equals(localIp)) {
                throw new IllegalArgumentException("Refusing to block your own local host IP: " + ip);
            }
        } catch (Exception ignored) {
        }
        return ip;
    }

    private String executeFirewallCommand(boolean block, String ip, String ruleName) {
        String os = System.getProperty("os.name").toLowerCase();
        List<String> cmd;

        if (os.contains("win")) {
            if (block) {
                cmd = List.of(
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        "name=" + ruleName, "dir=in", "action=block", "remoteip=" + ip
                );
            } else {
                cmd = List.of(
                        "netsh", "advfirewall", "firewall", "delete", "rule",
                        "name=" + ruleName
                );
            }
        } else {
            cmd = block
                    ? List.of("iptables", "-A", "INPUT", "-s", ip, "-j", "DROP")
                    : List.of("iptables", "-D", "INPUT", "-s", ip, "-j", "DROP");
        }

        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            StringBuilder output = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    output.append(line).append(" ");
                }
            }
            int exitCode = process.waitFor();
            if (exitCode == 0) {
                return block ? "OS firewall rule added successfully." : "OS firewall rule removed successfully.";
            }
            return "Saved to DB, but OS firewall command failed (run backend as Administrator). Output: " + output.toString().trim();
        } catch (Exception ex) {
            return "Saved to DB, but OS firewall execution threw an error: " + ex.getMessage();
        }
    }
}