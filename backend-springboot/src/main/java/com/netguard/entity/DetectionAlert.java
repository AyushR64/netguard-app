package com.netguard.entity;

import com.fasterxml.jackson.annotation.JsonProperty;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.CompoundIndex;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.Map;

@Document(collection = "detection_alerts")
@CompoundIndex(name = "time_cat_idx", def = "{'timestamp': -1, 'attackCategory': 1}")
public class DetectionAlert {

    @Id
    private String id;

    @Indexed(expireAfter = "30d")
    private Instant timestamp = Instant.now();

    private String srcIp;
    private String dstIp;
    private int srcPort;
    private int dstPort;
    private int protocol;
    private String attackCategory;

    @JsonProperty("isAttack")
    private boolean attack;

    private double confidence;
    private String source; // "LIVE" or "CSV"
    private Map<String, Object> rawFlow;

    public DetectionAlert() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }

    public String getSrcIp() { return srcIp; }
    public void setSrcIp(String srcIp) { this.srcIp = srcIp; }

    public String getDstIp() { return dstIp; }
    public void setDstIp(String dstIp) { this.dstIp = dstIp; }

    public int getSrcPort() { return srcPort; }
    public void setSrcPort(int srcPort) { this.srcPort = srcPort; }

    public int getDstPort() { return dstPort; }
    public void setDstPort(int dstPort) { this.dstPort = dstPort; }

    public int getProtocol() { return protocol; }
    public void setProtocol(int protocol) { this.protocol = protocol; }

    public String getAttackCategory() { return attackCategory; }
    public void setAttackCategory(String attackCategory) { this.attackCategory = attackCategory; }

    @JsonProperty("isAttack")
    public boolean isAttack() { return attack; }

    @JsonProperty("isAttack")
    public void setAttack(boolean attack) { this.attack = attack; }

    public double getConfidence() { return confidence; }
    public void setConfidence(double confidence) { this.confidence = confidence; }

    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }

    public Map<String, Object> getRawFlow() { return rawFlow; }
    public void setRawFlow(Map<String, Object> rawFlow) { this.rawFlow = rawFlow; }
}