package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"vap-agent/internal/collector"
)

type Config struct {
	BackendURL      string `json:"backend_url"`
	DeviceID        string `json:"device_id"`
	AgentKey        string `json:"agent_key"`
	EnrollmentToken string `json:"enrollment_token,omitempty"`
	CheckinInterval int    `json:"checkin_interval_sec"`
	// SHA-256 fingerprint of the console's TLS certificate, for self-signed / internal-CA servers.
	TLSPinSHA256 string `json:"tls_pin_sha256,omitempty"`
	// keyWasPlaintext is set when the stored key predates encryption, so it gets re-saved.
	keyWasPlaintext bool
}

// DefaultConsoleURL is the console an agent uses when it was given no address: the production
// console. Install scripts and the Agents page's enroll command always pass the address (and the
// certificate pin) of the console they came from. A build for another console sets it with the
// linker flag -X vap-agent/internal/client.DefaultConsoleURL=https://host:port (build_agent.cmd
// does this when VAP_CONSOLE_URL is set).
var DefaultConsoleURL = "https://192.168.10.25:18443"

type AgentClient struct {
	cfg        Config
	httpClient *http.Client
}

func NewAgentClient(cfg Config) *AgentClient {
	if cfg.BackendURL == "" {
		cfg.BackendURL = DefaultConsoleURL
	}
	if strings.HasPrefix(strings.ToLower(cfg.BackendURL), "http://") {
		fmt.Println("Warning: the VAP console URL uses plain HTTP; the agent key and inventory travel unencrypted. Use https://.")
	}
	return &AgentClient{
		cfg:        cfg,
		httpClient: newHTTPClient(cfg.TLSPinSHA256),
	}
}

// SetTLSPin sets the server certificate fingerprint to trust (see tlspin.go).
func (c *AgentClient) SetTLSPin(pin string) {
	c.cfg.TLSPinSHA256 = normalizePin(pin)
	c.httpClient = newHTTPClient(c.cfg.TLSPinSHA256)
}

// ReadTLSPinFromRegistry returns a pin the installer script wrote before enrollment, if any.
func ReadTLSPinFromRegistry() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\VAP\Agent`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	pin, _, _ := k.GetStringValue("TLSPinSHA256")
	return normalizePin(pin)
}

// LoadConfigFromRegistry retrieves BackendURL, DeviceID, and AgentKey from Registry HKLM\SOFTWARE\VAP\Agent or config.json
func LoadConfigFromRegistry() (Config, error) {
	var cfg Config
	cfg.BackendURL = DefaultConsoleURL
	cfg.CheckinInterval = 14400

	// 1. Try Registry
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\VAP\Agent`, registry.QUERY_VALUE)
	if err == nil {
		url, _, _ := k.GetStringValue("BackendURL")
		deviceID, _, _ := k.GetStringValue("DeviceID")
		agentKey, _, _ := k.GetStringValue("AgentKey")
		token, _, _ := k.GetStringValue("EnrollmentToken")
		pin, _, _ := k.GetStringValue("TLSPinSHA256")
		k.Close()
		cfg.TLSPinSHA256 = normalizePin(pin)
		if agentKey != "" {
			plain, legacy, err := unprotectSecret(agentKey)
			if err != nil {
				return cfg, err
			}
			agentKey = plain
			cfg.keyWasPlaintext = legacy
		}

		if url != "" {
			cfg.BackendURL = url
		}
		if deviceID != "" {
			cfg.DeviceID = deviceID
		}
		if agentKey != "" {
			cfg.AgentKey = agentKey
		}
		if token != "" {
			cfg.EnrollmentToken = token
		}
		if cfg.AgentKey != "" {
			if cfg.keyWasPlaintext {
				_ = SaveConfigToRegistry(cfg) // migrate: encrypt the key and lock the key down
			}
			return cfg, nil
		}
	}

	// 2. Fallback to config.json
	exePath, err := os.Executable()
	if err == nil {
		jsonPath := filepath.Join(filepath.Dir(exePath), "config.json")
		data, err := os.ReadFile(jsonPath)
		if err == nil {
			var jsonCfg Config
			if err := json.Unmarshal(data, &jsonCfg); err == nil {
				if jsonCfg.BackendURL != "" {
					cfg.BackendURL = jsonCfg.BackendURL
				}
				if jsonCfg.DeviceID != "" {
					cfg.DeviceID = jsonCfg.DeviceID
				}
				if jsonCfg.AgentKey != "" {
					plain, legacy, err := unprotectSecret(jsonCfg.AgentKey)
					if err != nil {
						return cfg, err
					}
					cfg.AgentKey = plain
					cfg.keyWasPlaintext = legacy
				}
				if jsonCfg.TLSPinSHA256 != "" {
					cfg.TLSPinSHA256 = normalizePin(jsonCfg.TLSPinSHA256)
				}
			}
		}
	}
	if cfg.keyWasPlaintext && cfg.AgentKey != "" {
		_ = SaveConfigToRegistry(cfg)
	}

	return cfg, nil
}

// SaveConfigToRegistry persists DeviceID, AgentKey, and BackendURL to Registry or config.json
func SaveConfigToRegistry(cfg Config) error {
	protectedKey, err := protectSecret(cfg.AgentKey)
	if err != nil {
		return err
	}
	var regErr error
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\VAP\Agent`, registry.ALL_ACCESS)
	if err == nil {
		_ = k.SetStringValue("BackendURL", cfg.BackendURL)
		_ = k.SetStringValue("DeviceID", cfg.DeviceID)
		_ = k.SetStringValue("AgentKey", protectedKey)
		_ = k.SetStringValue("TLSPinSHA256", cfg.TLSPinSHA256)
		_ = k.DeleteValue("EnrollmentToken") // single-use and already spent: no reason to keep it
		k.Close()
		if aclErr := restrictRegistryKey(); aclErr != nil {
			fmt.Printf("Warning: could not restrict access to the agent registry key: %v\n", aclErr)
		}
	} else {
		regErr = err
	}

	// config.json fallback, with the same encrypted key and an admin/SYSTEM-only ACL.
	exePath, err := os.Executable()
	if err == nil {
		jsonPath := filepath.Join(filepath.Dir(exePath), "config.json")
		stored := cfg
		stored.AgentKey = protectedKey
		stored.EnrollmentToken = ""
		data, _ := json.MarshalIndent(stored, "", "  ")
		if writeErr := os.WriteFile(jsonPath, data, 0600); writeErr == nil {
			if aclErr := restrictFile(jsonPath); aclErr != nil {
				fmt.Printf("Warning: could not restrict access to %s: %v\n", jsonPath, aclErr)
			}
		}
	}

	return regErr
}

// Enroll performs single-use token bootstrap trust enrollment with backend
func (c *AgentClient) Enroll(token string, backendURL string) error {
	if backendURL != "" {
		c.cfg.BackendURL = backendURL
	}
	hostname, _ := os.Hostname()

	reqBody := map[string]interface{}{
		"token":        token,
		"hostname":     hostname,
		"hardware_id":  hostname,
		"os_info":      "Windows Endpoint",
		"ip_addresses": collector.NetworkAddresses(), // the console only sees a NAT or Docker gateway address
		"primary_ip":   collector.InternetIP(),
	}
	bodyBytes, _ := json.Marshal(reqBody)

	enrollURL := strings.TrimRight(c.cfg.BackendURL, "/") + "/api/agent/enroll"
	resp, err := c.httpClient.Post(enrollURL, "application/json", bytes.NewBuffer(bodyBytes))
	if err != nil {
		return fmt.Errorf("enrollment HTTP request failed: %w%s", err, certificateHint(err, c.cfg.TLSPinSHA256))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respData, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("enrollment rejected (Status %d): %s", resp.StatusCode, string(respData))
	}

	var enrollResult struct {
		DeviceID    string `json:"device_id"`
		AgentKey    string `json:"agent_key"`
		IntervalSec int    `json:"checkin_interval_sec"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&enrollResult); err != nil {
		return fmt.Errorf("failed to parse enrollment response: %w", err)
	}

	c.cfg.DeviceID = enrollResult.DeviceID
	c.cfg.AgentKey = enrollResult.AgentKey
	c.cfg.EnrollmentToken = ""
	if enrollResult.IntervalSec > 0 {
		c.cfg.CheckinInterval = enrollResult.IntervalSec
	}

	if err := SaveConfigToRegistry(c.cfg); err != nil {
		fmt.Printf("Warning: Failed to write registry credentials: %v\n", err)
	}

	fmt.Printf("Enrollment Successful! DeviceID: %s\n", c.cfg.DeviceID)
	return nil
}

// nonNil makes an empty list encode as [] rather than null, which older consoles reject.
func nonNil[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

// PerformCheckin collects asset properties, misconfigurations, and shadow IT signals and posts to checkin endpoint
func (c *AgentClient) PerformCheckin() error {
	if c.cfg.AgentKey == "" || c.cfg.DeviceID == "" {
		return fmt.Errorf("agent is not enrolled yet. Run enrollment first")
	}

	assetPayload, softwareList, err := collector.CollectAssetProperties()
	if err != nil {
		return fmt.Errorf("asset collection error: %w", err)
	}

	misconfigs, err := collector.CollectMisconfigurations()
	if err != nil {
		return fmt.Errorf("misconfiguration collection error: %w", err)
	}

	shadowITFlags, err := collector.CollectShadowITSignals(softwareList)
	if err != nil {
		return fmt.Errorf("shadow IT collection error: %w", err)
	}

	checkinData := map[string]interface{}{
		"agent_id":           c.cfg.DeviceID,
		"collected_at":       time.Now().UTC().Format(time.RFC3339),
		"asset":              assetPayload,
		"software_inventory": nonNil(softwareList),
		"misconfigurations":  nonNil(misconfigs),
		"shadow_it_flags":    nonNil(shadowITFlags),
	}

	bodyBytes, err := json.Marshal(checkinData)
	if err != nil {
		return fmt.Errorf("failed to marshal checkin payload: %w", err)
	}

	checkinURL := strings.TrimRight(c.cfg.BackendURL, "/") + "/api/agent/checkin"
	req, err := http.NewRequest("POST", checkinURL, bytes.NewBuffer(bodyBytes))
	if err != nil {
		return fmt.Errorf("failed to create checkin request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Key", c.cfg.AgentKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("checkin HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("checkin rejected: Agent key has been revoked by admin")
	}

	if resp.StatusCode != http.StatusOK {
		respData, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("checkin returned status %d: %s", resp.StatusCode, string(respData))
	}

	return nil
}
