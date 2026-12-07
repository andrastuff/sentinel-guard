package config

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
)

const maxEnvSize = 64 * 1024

// Env berisi isi file .env. Nilai rahasia tidak pernah ditulis ke log atau
// pesan error.
type Env map[string]string

// resolveSecretFiles mengisi rahasia dari NAME_FILE (mis. LoadCredential systemd)
// bila NAME kosong. Path relatif dihitung dari folder file .env.
func (e Env) resolveSecretFiles(baseDir string) error {
	for _, k := range Keys {
		if !k.Secret || e.get(k.Name) != "" {
			continue
		}
		path := e.get(k.Name + "_FILE")
		if path == "" {
			continue
		}
		data, err := readLimited(relativeTo(baseDir, path), maxTokenSize)
		if err != nil {
			return fmt.Errorf("read %s_FILE: %w", k.Name, err)
		}
		e[k.Name] = strings.TrimSpace(string(data))
	}
	return nil
}

// LoadEnv membaca file KEY=VALUE sederhana: komentar (#), baris kosong,
// prefiks "export", dan nilai berkutip tunggal/ganda.
func LoadEnv(path string) (Env, error) {
	data, err := readLimited(path, maxEnvSize)
	if err != nil {
		return nil, fmt.Errorf("read env file: %w", err)
	}
	env := Env{}
	for i, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" || strings.ContainsAny(key, " \t") {
			return nil, fmt.Errorf("env file line %d is not KEY=VALUE", i+1)
		}
		value = strings.TrimSpace(value)
		if n := len(value); n >= 2 && (value[0] == '"' && value[n-1] == '"' || value[0] == '\'' && value[n-1] == '\'') {
			value = value[1 : n-1]
		} else if idx := strings.Index(value, " #"); idx >= 0 {
			value = strings.TrimSpace(value[:idx])
		}
		env[key] = value
	}
	return env, nil
}

func (e Env) get(key string) string { return strings.TrimSpace(e[key]) }

// Email adalah pengaturan SMTP hasil validasi.
type Email struct {
	Host, Username, Password, From, TLS string
	Port                                int
	To                                  []string
}

// EmailConfig mengembalikan (nil, nil) bila SMTP_HOST kosong (email nonaktif).
func (e Env) EmailConfig() (*Email, error) {
	if e.get("SMTP_HOST") == "" {
		return nil, nil
	}
	cfg := &Email{
		Host: e.get("SMTP_HOST"), Username: e.get("SMTP_USERNAME"), Password: e["SMTP_PASSWORD"],
		From: e.get("SMTP_FROM"), TLS: strings.ToLower(e.get("SMTP_TLS")),
	}
	if cfg.TLS == "" {
		cfg.TLS = "starttls"
	}
	if cfg.TLS != "starttls" && cfg.TLS != "tls" && cfg.TLS != "none" {
		return nil, errors.New("SMTP_TLS must be starttls, tls or none")
	}
	port := e.get("SMTP_PORT")
	if port == "" {
		port = map[string]string{"starttls": "587", "tls": "465", "none": "25"}[cfg.TLS]
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return nil, errors.New("SMTP_PORT must be a port number")
	}
	cfg.Port = p
	if _, err := mail.ParseAddress(cfg.From); err != nil {
		return nil, errors.New("SMTP_FROM must be an email address")
	}
	for _, to := range strings.Split(e.get("SMTP_TO"), ",") {
		if to = strings.TrimSpace(to); to == "" {
			continue
		}
		if _, err := mail.ParseAddress(to); err != nil {
			return nil, errors.New("SMTP_TO must be a comma separated list of email addresses")
		}
		cfg.To = append(cfg.To, to)
	}
	if len(cfg.To) == 0 {
		return nil, errors.New("SMTP_TO must list at least one recipient")
	}
	if (cfg.Username == "") != (cfg.Password == "") {
		return nil, errors.New("SMTP_USERNAME and SMTP_PASSWORD must be set together")
	}
	if cfg.Username != "" && cfg.TLS == "none" && cfg.Host != "localhost" && cfg.Host != "127.0.0.1" {
		return nil, errors.New("SMTP authentication requires SMTP_TLS starttls or tls")
	}
	return cfg, nil
}

// Telegram mengembalikan (token, chatID, aktif, error).
func (e Env) Telegram() (string, string, bool, error) {
	token, chat := e.get("TELEGRAM_BOT_TOKEN"), e.get("TELEGRAM_CHAT_ID")
	if token == "" && chat == "" {
		return "", "", false, nil
	}
	if token == "" || chat == "" {
		return "", "", false, errors.New("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set together")
	}
	if !bearerTokenPattern.MatchString(strings.ReplaceAll(token, ":", "")) {
		return "", "", false, errors.New("TELEGRAM_BOT_TOKEN has an unexpected format")
	}
	return token, chat, true, nil
}

// DeadmanURL mengembalikan URL ping (mis. healthchecks.io) atau "" bila nonaktif.
func (e Env) DeadmanURL() (string, error) {
	raw := e.get("DEADMAN_URL")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("DEADMAN_URL must be an HTTPS URL without credentials")
	}
	return raw, nil
}
