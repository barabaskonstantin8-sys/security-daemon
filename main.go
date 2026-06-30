package main

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"gopkg.in/yaml.v3"
)

// --- CONFIGURATION ---
type Config struct {
	BotToken      string `yaml:"bot_token"`
	ChatID        string `yaml:"chat_id"`
	AdminPassword string `yaml:"admin_password"`
	WhitelistFile string `yaml:"whitelist_file"`
	LogFilePath   string `yaml:"log_file_path"`
	DBPath        string `yaml:"db_path"`
}

var (
	cfg          Config
	db           *sql.DB
	activeBlocks = make(map[string]bool)
	blocksMutex  sync.RWMutex
	whitelist    = make(map[string]bool)
)

func loadConfig(configPath string) {
	f, err := os.Open(configPath)
	if err != nil {
		fmt.Printf("[ERROR] Cannot open config file at %s: %v\n", configPath, err)
		os.Exit(1)
	}
	defer f.Close()
	yaml.NewDecoder(f).Decode(&cfg)
}

func initDB() {
	var err error
	db, err = sql.Open("sqlite3", cfg.DBPath)
	if err != nil {
		fmt.Printf("[ERROR] Cannot open database: %v\n", err)
		os.Exit(1)
	}
	db.Exec(`CREATE TABLE IF NOT EXISTS blocks (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, reason TEXT, blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP, is_active BOOLEAN DEFAULT 1);`)
}

func startAutoCleanup() {
	ticker := time.NewTicker(24 * time.Hour)
	for range ticker.C {
		db.Exec("DELETE FROM blocks WHERE blocked_at < date('now', '-30 days')")
	}
}

func loadActiveBlocks() {
	rows, err := db.Query("SELECT ip FROM blocks WHERE is_active = 1")
	if err != nil {
		return
	}
	defer rows.Close()

	blocksMutex.Lock()
	defer blocksMutex.Unlock()
	for rows.Next() {
		var ip string
		rows.Scan(&ip)
		activeBlocks[ip] = true
		exec.Command("sudo", "ipset", "add", "blacklist", ip).Run()
	}
}

type SuricataLog struct {
	SrcIP string `json:"src_ip"`
	Alert struct {
		Signature string `json:"signature"`
	} `json:"alert"`
}

type Update struct {
	Result []struct {
		Message struct {
			Text string `json:"text"`
			Chat struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		} `json:"message"`
		UpdateID int `json:"update_id"`
	} `json:"result"`
}

func loadWhitelist() {
	data, err := os.ReadFile(cfg.WhitelistFile)
	if err != nil {
		return
	}
	for _, ip := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(ip) != "" {
			whitelist[strings.TrimSpace(ip)] = true
		}
	}
}

func isWhitelisted(ip string) bool {
	return whitelist[ip]
}

func addToWhitelist(ip string) {
	file, _ := os.OpenFile(cfg.WhitelistFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	defer file.Close()
	file.WriteString(ip + "\n")
	whitelist[ip] = true
}

func banIP(ip string) {
	blocksMutex.RLock()
	if activeBlocks[ip] {
		blocksMutex.RUnlock()
		return
	}
	blocksMutex.RUnlock()

	db.Exec("INSERT INTO blocks (ip, reason) VALUES (?, ?)", ip, "AUTO-BAN")
	exec.Command("sudo", "ipset", "add", "blacklist", ip).Run()

	blocksMutex.Lock()
	activeBlocks[ip] = true
	blocksMutex.Unlock()

	sendMsg(fmt.Sprintf("🚨 *ALERT*\nIP: %s\nStatus: BLOCKED (IPSET)", ip))
}

func unbanIP(ipToUnban string) bool {
	res, _ := db.Exec("UPDATE blocks SET is_active = 0 WHERE ip = ? AND is_active = 1", ipToUnban)
	rows, _ := res.RowsAffected()
	if rows > 0 {
		exec.Command("sudo", "ipset", "del", "blacklist", ipToUnban).Run()
		blocksMutex.Lock()
		delete(activeBlocks, ipToUnban)
		blocksMutex.Unlock()
		return true
	}
	return false
}

func sendMsg(text string) {
	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", cfg.BotToken)
	payload := map[string]string{"chat_id": cfg.ChatID, "text": text, "parse_mode": "Markdown"}
	jsonPayload, _ := json.Marshal(payload)
	http.Post(apiURL, "application/json", bytes.NewBuffer(jsonPayload))
}

func ListenForCommands() {
	lastUpdateID := 0
	for {
		time.Sleep(3 * time.Second)
		resp, err := http.Get(fmt.Sprintf("https://api.telegram.org/bot%s/getUpdates?offset=%d", cfg.BotToken, lastUpdateID+1))
		if err != nil {
			continue
		}
		var update Update
		json.NewDecoder(resp.Body).Decode(&update)
		resp.Body.Close()

		for _, res := range update.Result {
			lastUpdateID = res.UpdateID
			if fmt.Sprintf("%d", res.Message.Chat.ID) != cfg.ChatID {
				continue
			}

			parts := strings.Split(strings.TrimSpace(res.Message.Text), " ")
			switch parts[0] {
			case "/status":
				sendMsg(fmt.Sprintf("🛡 *STATUS*\nActive ✅\nBlocked: %d", len(activeBlocks)))
			case "/clear_history":
				if len(parts) >= 2 && parts[1] == cfg.AdminPassword {
					db.Exec("DELETE FROM blocks")
					sendMsg("✅ History wiped successfully.")
				} else {
					sendMsg("❌ Unauthorized or wrong password.")
				}
			case "/block":
				if len(parts) >= 3 && parts[2] == cfg.AdminPassword {
					banIP(parts[1])
					sendMsg("✅ IP blocked.")
				} else {
					sendMsg("❌ Unauthorized or wrong password.")
				}
			case "/unblock":
				if len(parts) >= 3 && parts[2] == cfg.AdminPassword {
					if unbanIP(parts[1]) {
						sendMsg("✅ IP unblocked.")
					} else {
						sendMsg("⚠️ IP not found.")
					}
				} else {
					sendMsg("❌ Unauthorized or wrong password.")
				}
			case "/whitelist":
				if len(parts) >= 3 && parts[2] == cfg.AdminPassword {
					addToWhitelist(parts[1])
					sendMsg("✅ IP added to whitelist.")
				} else {
					sendMsg("❌ Unauthorized or wrong password.")
				}
			}
		}
	}
}

func main() {
	configPath := flag.String("config", "config.yaml", "path to the configuration file")
	flag.Parse()

	loadConfig(*configPath)
	initDB()
	loadActiveBlocks()
	loadWhitelist()

	go ListenForCommands()
	go startAutoCleanup()

	fmt.Println("[*] Security Daemon active.")

	file, err := os.Open(cfg.LogFilePath)
	if err != nil {
		fmt.Printf("[ERROR] Cannot open log file: %v\n", err)
		return
	}
	defer file.Close()
	file.Seek(0, 2)
	reader := bufio.NewReader(file)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			time.Sleep(1 * time.Second)
			continue
		}
		var sLog SuricataLog
		if json.Unmarshal([]byte(line), &sLog) == nil && strings.Contains(sLog.Alert.Signature, "STP-STARTUP") {
			if !isWhitelisted(sLog.SrcIP) {
				banIP(sLog.SrcIP)
			}
		}
	}
}
