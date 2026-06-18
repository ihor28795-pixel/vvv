// scanner.go - Ядро FTP сканера
package main

import (
    "crypto/tls"
    "encoding/json"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "regexp"
    "strings"
    "sync"
    "time"

    "github.com/jlaffaye/ftp"
    "github.com/pkg/sftp"
    "golang.org/x/crypto/ssh"
)

// ========================
// КОНФИГУРАЦИЯ
// ========================

type Config struct {
    Host      string
    Port      int
    Username  string
    Password  string
    Protocol  string
    Path      string
    Workers   int
    MaxDepth  int
    MaxSize   int64
}

// ========================
// FTP КЛИЕНТ
// ========================

type FTPClient struct {
    config    *Config
    ftpConn   *ftp.ServerConn
    sftpConn  *sftp.Client
    sshClient *ssh.Client
}

func NewFTPClient(cfg *Config) *FTPClient {
    return &FTPClient{config: cfg}
}

func (c *FTPClient) Connect() error {
    addr := fmt.Sprintf("%s:%d", c.config.Host, c.config.Port)

    switch c.config.Protocol {
    case "ftp":
        conn, err := ftp.Dial(addr, ftp.DialWithTimeout(10*time.Second))
        if err != nil {
            return fmt.Errorf("FTP dial error: %w", err)
        }
        c.ftpConn = conn
        if err := c.ftpConn.Login(c.config.Username, c.config.Password); err != nil {
            return fmt.Errorf("FTP login error: %w", err)
        }
        return nil

    case "ftps":
        tlsConfig := &tls.Config{InsecureSkipVerify: true}
        conn, err := ftp.Dial(addr,
            ftp.DialWithTimeout(10*time.Second),
            ftp.DialWithTLS(tlsConfig),
        )
        if err != nil {
            return fmt.Errorf("FTPS dial error: %w", err)
        }
        c.ftpConn = conn
        if err := c.ftpConn.Login(c.config.Username, c.config.Password); err != nil {
            return fmt.Errorf("FTPS login error: %w", err)
        }
        return nil

    case "sftp":
        sshConfig := &ssh.ClientConfig{
            User: c.config.Username,
            Auth: []ssh.AuthMethod{ssh.Password(c.config.Password)},
            HostKeyCallback: ssh.InsecureIgnoreHostKey(),
            Timeout:         10 * time.Second,
        }
        client, err := ssh.Dial("tcp", addr, sshConfig)
        if err != nil {
            return fmt.Errorf("SSH dial error: %w", err)
        }
        c.sshClient = client
        sftpConn, err := sftp.NewClient(client)
        if err != nil {
            return fmt.Errorf("SFTP client error: %w", err)
        }
        c.sftpConn = sftpConn
        return nil

    default:
        return fmt.Errorf("unsupported protocol: %s", c.config.Protocol)
    }
}

func (c *FTPClient) ListFiles(path string) ([]FileEntry, error) {
    var entries []FileEntry

    switch c.config.Protocol {
    case "ftp", "ftps":
        list, err := c.ftpConn.List(path)
        if err != nil {
            return nil, err
        }
        for _, item := range list {
            entries = append(entries, FileEntry{
                Name:  item.Name,
                Size:  int64(item.Size),
                IsDir: item.Type == ftp.EntryTypeFolder,
                Path:  joinPath(path, item.Name),
            })
        }

    case "sftp":
        list, err := c.sftpConn.ReadDir(path)
        if err != nil {
            return nil, err
        }
        for _, item := range list {
            entries = append(entries, FileEntry{
                Name:  item.Name(),
                Size:  item.Size(),
                IsDir: item.IsDir(),
                Path:  joinPath(path, item.Name()),
            })
        }
    }

    return entries, nil
}

func (c *FTPClient) ReadFile(path string, maxSize int64) ([]byte, error) {
    var reader io.ReadCloser
    var err error

    switch c.config.Protocol {
    case "ftp", "ftps":
        reader, err = c.ftpConn.Retr(path)
        if err != nil {
            return nil, err
        }
        defer reader.Close()

    case "sftp":
        reader, err = c.sftpConn.Open(path)
        if err != nil {
            return nil, err
        }
        defer reader.Close()
    }

    data := make([]byte, maxSize)
    n, err := reader.Read(data)
    if err != nil && err != io.EOF {
        return nil, err
    }
    return data[:n], nil
}

func (c *FTPClient) Close() {
    if c.ftpConn != nil {
        c.ftpConn.Quit()
    }
    if c.sftpConn != nil {
        c.sftpConn.Close()
    }
    if c.sshClient != nil {
        c.sshClient.Close()
    }
}

type FileEntry struct {
    Name  string
    Size  int64
    IsDir bool
    Path  string
}

func joinPath(parent, child string) string {
    if parent == "/" {
        return "/" + child
    }
    return parent + "/" + child
}

// ========================
// ПАТТЕРНЫ ДЛЯ ПОИСКА (50+)
// ========================

type Secret struct {
    Type  string `json:"type"`
    Value string `json:"value"`
    File  string `json:"file"`
    Line  int    `json:"line"`
}

var patterns = map[string]*regexp.Regexp{
    // AWS
    "AWS Access Key":            regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
    "AWS Secret Key":            regexp.MustCompile(`[A-Za-z0-9/+=]{40}`),
    // Google
    "Google API Key":            regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
    "Google OAuth":              regexp.MustCompile(`[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com`),
    // GitHub
    "GitHub Token":              regexp.MustCompile(`ghp_[0-9a-zA-Z]{36}`),
    "GitHub PAT":                regexp.MustCompile(`github_pat_[0-9a-zA-Z]{22}_[0-9a-zA-Z]{59}`),
    // GitLab
    "GitLab Token":              regexp.MustCompile(`glpat-[0-9a-zA-Z\-]{20}`),
    // Tokens
    "JWT Token":                 regexp.MustCompile(`eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}`),
    "Slack Token":               regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z]{10,}`),
    "Discord Webhook":           regexp.MustCompile(`https://discord\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_-]+`),
    "Telegram Token":            regexp.MustCompile(`[0-9]{9,10}:[A-Za-z0-9_-]{35}`),
    // Private Keys
    "RSA Private Key":           regexp.MustCompile(`-----BEGIN RSA PRIVATE KEY-----`),
    "OpenSSH Private Key":       regexp.MustCompile(`-----BEGIN OPENSSH PRIVATE KEY-----`),
    "PKCS8 Private Key":         regexp.MustCompile(`-----BEGIN PRIVATE KEY-----`),
    // Payment
    "Stripe Secret Key":         regexp.MustCompile(`sk_(live|test)_[0-9a-zA-Z]{24,}`),
    "Stripe Publishable Key":    regexp.MustCompile(`pk_(live|test)_[0-9a-zA-Z]{24,}`),
    // Databases
    "PostgreSQL URL":            regexp.MustCompile(`postgresql://[^:]+:[^@]+@[^/]+`),
    "MySQL URL":                 regexp.MustCompile(`mysql://[^:]+:[^@]+@[^/]+`),
    "MongoDB URL":               regexp.MustCompile(`mongodb://[^:]+:[^@]+@[^/]+`),
    "Redis URL":                 regexp.MustCompile(`redis://[^:]+:[^@]+@[^/]+`),
    // API Keys
    "Generic API Key":           regexp.MustCompile(`(?i)(api[_-]?key|apikey)\s*[:=]\s*['"]?([a-zA-Z0-9_-]{16,64})`),
    "Generic Secret":            regexp.MustCompile(`(?i)(secret|token)\s*[:=]\s*['"]?([a-zA-Z0-9_-]{16,64})`),
    // Passwords
    "Password in config":        regexp.MustCompile(`(?i)(password|passwd|pwd|pass)\s*[:=]\s*['"]?([^\s'"]{6,32})`),
    "Database Password":         regexp.MustCompile(`(?i)(db_password|dbpass)\s*[:=]\s*['"]?([^\s'"]{6,32})`),
    // Messaging
    "SendGrid Key":              regexp.MustCompile(`SG\.[a-zA-Z0-9_-]{22,}`),
    "Twilio Key":                regexp.MustCompile(`SK[0-9a-fA-F]{32}`),
    "Twilio SID":                regexp.MustCompile(`AC[0-9a-fA-F]{32}`),
    // Cloud
    "DigitalOcean Token":        regexp.MustCompile(`dop_[0-9a-zA-Z]{16,}`),
    "Heroku API Key":            regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`),
    // Crypto
    "Bitcoin Address":           regexp.MustCompile(`[13][a-km-zA-HJ-NP-Z1-9]{25,34}`),
    "Ethereum Address":          regexp.MustCompile(`0x[a-fA-F0-9]{40}`),
    // SSH
    "SSH Public Key":            regexp.MustCompile(`ssh-(rsa|dss|ed25519|ecdsa) [A-Za-z0-9+/=]+`),
    // Certificates
    "Certificate":               regexp.MustCompile(`-----BEGIN CERTIFICATE-----`),
    // Config
    "Environment Variable":      regexp.MustCompile(`(?i)^(export\s+)?[A-Z_]+=[^\s]+$`),
    // Docker & K8s
    "Docker Config":             regexp.MustCompile(`"auths":\s*{[^}]+}`),
    "K8s Secret":                regexp.MustCompile(`(?i)kind:\s*Secret`),
    // OAuth
    "OAuth Token":               regexp.MustCompile(`[a-f0-9]{32}`),
    // General
    "UUID":                      regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`),
    "Hex Token":                 regexp.MustCompile(`[a-fA-F0-9]{32,64}`),
}

func findSecrets(data []byte, file string) []Secret {
    var found []Secret
    lines := strings.Split(string(data), "\n")

    for num, line := range lines {
        for typ, re := range patterns {
            matches := re.FindAllStringSubmatch(line, -1)
            for _, match := range matches {
                val := match[0]
                if len(match) > 1 && match[1] != "" {
                    val = match[1]
                }
                if len(val) > 80 {
                    val = val[:80] + "..."
                }
                if len(val) < 4 {
                    continue
                }
                if strings.Contains(strings.ToLower(val), "example") ||
                   strings.Contains(strings.ToLower(val), "sample") {
                    continue
                }
                found = append(found, Secret{
                    Type:  typ,
                    Value: val,
                    File:  file,
                    Line:  num + 1,
                })
            }
        }
    }
    return found
}

func isBinary(data []byte) bool {
    if len(data) == 0 {
        return false
    }
    zeros := 0
    check := 512
    if len(data) < check {
        check = len(data)
    }
    for i := 0; i < check; i++ {
        if data[i] == 0 {
            zeros++
        }
    }
    return zeros > check/10
}

func isSuspicious(path string) bool {
    lower := strings.ToLower(path)
    susp := []string{
        ".env", ".key", ".pem", ".p12", ".htpasswd",
        "id_rsa", "credentials", "secrets", "password",
        "passwd", ".ssh", "config.json", "docker-compose.yml",
        "kubeconfig", ".aws/credentials",
    }
    for _, s := range susp {
        if strings.Contains(lower, s) {
            return true
        }
    }
    return false
}

func shouldSkip(path string) bool {
    skipExts := map[string]bool{
        ".jpg": true, ".jpeg": true, ".png": true, ".gif": true,
        ".mp4": true, ".avi": true, ".mkv": true,
        ".mp3": true, ".wav": true,
        ".zip": true, ".rar": true, ".7z": true,
        ".exe": true, ".dll": true, ".so": true,
        ".pdf": true, ".docx": true, ".xlsx": true,
    }
    ext := strings.ToLower(filepath.Ext(path))
    return skipExts[ext]
}

// ========================
// СКАНЕР
// ========================

type ScanResult struct {
    TotalFiles    int      `json:"total_files"`
    ScannedFiles  int      `json:"scanned_files"`
    Secrets       []Secret `json:"secrets"`
    Suspicious    []string `json:"suspicious"`
    Errors        []string `json:"errors"`
    StartTime     time.Time
    EndTime       time.Time
    Duration      time.Duration
    Host          string   `json:"host"`
    Timestamp     string   `json:"timestamp"`
}

func RunScan(cfg *Config, progressFn func(int, int, string)) (*ScanResult, error) {
    result := &ScanResult{
        Secrets:    []Secret{},
        Suspicious: []string{},
        Errors:     []string{},
        StartTime:  time.Now(),
        Host:       cfg.Host,
        Timestamp:  time.Now().Format("2006-01-02 15:04:05"),
    }

    client := NewFTPClient(cfg)
    if err := client.Connect(); err != nil {
        return nil, err
    }
    defer client.Close()

    if progressFn != nil {
        progressFn(0, 0, "Подключено к FTP")
    }

    var allFiles []string
    err := collectFiles(client, cfg.Path, 0, cfg.MaxDepth, &allFiles)
    if err != nil {
        return nil, err
    }
    result.TotalFiles = len(allFiles)

    if progressFn != nil {
        progressFn(0, result.TotalFiles, fmt.Sprintf("Найдено файлов: %d", result.TotalFiles))
    }

    fileChan := make(chan string, len(allFiles))
    secretChan := make(chan []Secret, 1000)
    suspChan := make(chan string, 1000)
    errChan := make(chan string, 1000)
    var wg sync.WaitGroup
    var mu sync.Mutex
    scanned := 0
    foundCount := 0

    for i := 0; i < cfg.Workers; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for file := range fileChan {
                if shouldSkip(file) {
                    mu.Lock()
                    scanned++
                    mu.Unlock()
                    continue
                }

                data, err := client.ReadFile(file, cfg.MaxSize)
                if err != nil {
                    errChan <- fmt.Sprintf("%s: %v", file, err)
                    mu.Lock()
                    scanned++
                    mu.Unlock()
                    continue
                }

                if isBinary(data) {
                    mu.Lock()
                    scanned++
                    mu.Unlock()
                    continue
                }

                found := findSecrets(data, file)
                if len(found) > 0 {
                    secretChan <- found
                    mu.Lock()
                    foundCount += len(found)
                    mu.Unlock()
                }

                if isSuspicious(file) {
                    suspChan <- file
                }

                mu.Lock()
                scanned++
                if scanned%100 == 0 && progressFn != nil {
                    progressFn(scanned, result.TotalFiles, fmt.Sprintf("Сканировано: %d, найдено: %d", scanned, foundCount))
                }
                mu.Unlock()
            }
        }()
    }

    for _, f := range allFiles {
        fileChan <- f
    }
    close(fileChan)

    go func() {
        wg.Wait()
        close(secretChan)
        close(suspChan)
        close(errChan)
    }()

    for secrets := range secretChan {
        result.Secrets = append(result.Secrets, secrets...)
    }
    for susp := range suspChan {
        result.Suspicious = append(result.Suspicious, susp)
    }
    for err := range errChan {
        result.Errors = append(result.Errors, err)
    }

    result.ScannedFiles = scanned
    result.EndTime = time.Now()
    result.Duration = result.EndTime.Sub(result.StartTime)

    if progressFn != nil {
        progressFn(result.TotalFiles, result.TotalFiles, "✅ Сканирование завершено!")
    }

    return result, nil
}

func collectFiles(client *FTPClient, path string, depth, maxDepth int, files *[]string) error {
    if depth > maxDepth {
        return nil
    }

    entries, err := client.ListFiles(path)
    if err != nil {
        return err
    }

    for _, e := range entries {
        if e.Name == "." || e.Name == ".." {
            continue
        }
        if e.IsDir {
            collectFiles(client, e.Path, depth+1, maxDepth, files)
        } else {
            *files = append(*files, e.Path)
        }
    }
    return nil
}

// ========================
// СОХРАНЕНИЕ ОТЧЕТОВ
// ========================

func SaveReport(result *ScanResult, filename string) error {
    data, err := json.MarshalIndent(result, "", "  ")
    if err != nil {
        return err
    }
    return os.WriteFile(filename, data, 0644)
}

func SaveCSV(result *ScanResult, filename string) error {
    f, err := os.Create(filename)
    if err != nil {
        return err
    }
    defer f.Close()

    f.WriteString("Type,File,Value,Line\n")
    for _, s := range result.Secrets {
        line := fmt.Sprintf("%s,%s,%s,%d\n",
            s.Type, s.File, strings.ReplaceAll(s.Value, ",", " "), s.Line)
        f.WriteString(line)
    }
    return nil
}

func SaveText(result *ScanResult, filename string) error {
    f, err := os.Create(filename)
    if err != nil {
        return err
    }
    defer f.Close()

    f.WriteString("🐘 MAMONT FTP SCANNER\n")
    f.WriteString(strings.Repeat("=", 60) + "\n\n")
    f.WriteString(fmt.Sprintf("🌐 Хост: %s\n", result.Host))
    f.WriteString(fmt.Sprintf("📁 Всего файлов: %d\n", result.TotalFiles))
    f.WriteString(fmt.Sprintf("✅ Сканировано: %d\n", result.ScannedFiles))
    f.WriteString(fmt.Sprintf("🔴 Секретов: %d\n", len(result.Secrets)))
    f.WriteString(fmt.Sprintf("⚠️ Подозрительных: %d\n", len(result.Suspicious)))
    f.WriteString(fmt.Sprintf("⏱️ Время: %s\n", result.Duration))
    f.WriteString(strings.Repeat("-", 60) + "\n\n")

    if len(result.Secrets) > 0 {
        f.WriteString("🔴 НАЙДЕННЫЕ СЕКРЕТЫ:\n")
        for i, s := range result.Secrets {
            if i >= 20 {
                f.WriteString(fmt.Sprintf("... и еще %d\n", len(result.Secrets)-20))
                break
            }
            f.WriteString(fmt.Sprintf("%d. %s\n", i+1, s.File))
            f.WriteString(fmt.Sprintf("   → %s: %s\n", s.Type, s.Value))
        }
    }
    return nil
}