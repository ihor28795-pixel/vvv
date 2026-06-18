// server.go - HTTP сервер
package main

import (
    "encoding/json"
    "fmt"
    "html/template"
    "log"
    "net/http"
    "os"
    "path/filepath"
    "strconv"
    "strings"
    "time"
)

// ========================
// ГЛОБАЛЬНЫЕ ПЕРЕМЕННЫЕ
// ========================

type ScanJob struct {
    Result     *ScanResult
    Status     string // idle, scanning, done, error
    Message    string
    Progress   int
    TotalFiles int
    Scanned    int
}

var currentJob = &ScanJob{
    Status:  "idle",
    Message: "Готов к сканированию",
}

// ========================
// ЗАПУСК СЕРВЕРА
// ========================

func startServer(port int) {
    // Статические файлы
    http.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

    // Главная страница
    http.HandleFunc("/", handleIndex)

    // API
    http.HandleFunc("/api/scan", handleScan)
    http.HandleFunc("/api/status", handleStatus)
    http.HandleFunc("/api/export", handleExport)

    log.Printf("🚀 Сервер запущен на http://localhost:%d", port)
    log.Fatal(http.ListenAndServe(fmt.Sprintf(":%d", port), nil))
}

// ========================
// ОБРАБОТЧИКИ
// ========================

func handleIndex(w http.ResponseWriter, r *http.Request) {
    tmpl, err := template.ParseFiles("templates/index.html")
    if err != nil {
        http.Error(w, err.Error(), http.StatusInternalServerError)
        return
    }
    tmpl.Execute(w, nil)
}

func handleScan(w http.ResponseWriter, r *http.Request) {
    if r.Method != "POST" {
        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
        return
    }

    var cfg Config
    if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
        http.Error(w, err.Error(), http.StatusBadRequest)
        return
    }

    // Проверяем обязательные поля
    if cfg.Host == "" || cfg.Username == "" || cfg.Password == "" {
        http.Error(w, "Host, username and password are required", http.StatusBadRequest)
        return
    }

    if cfg.Port == 0 {
        cfg.Port = 21
    }
    if cfg.Workers == 0 {
        cfg.Workers = 10
    }
    if cfg.MaxDepth == 0 {
        cfg.MaxDepth = 5
    }
    if cfg.MaxSize == 0 {
        cfg.MaxSize = 1024 * 1024 // 1MB
    }

    // Запускаем сканирование в фоне
    go runScan(&cfg)

    w.WriteHeader(http.StatusAccepted)
    json.NewEncoder(w).Encode(map[string]string{
        "status":  "started",
        "message": "Сканирование запущено",
    })
}

func runScan(cfg *Config) {
    currentJob.Status = "scanning"
    currentJob.Message = "Подключение к FTP..."
    currentJob.Progress = 0
    currentJob.TotalFiles = 0
    currentJob.Scanned = 0
    currentJob.Result = nil

    // Функция прогресса
    progressFn := func(scanned, total int, message string) {
        currentJob.Scanned = scanned
        currentJob.TotalFiles = total
        if total > 0 {
            currentJob.Progress = int(float64(scanned) / float64(total) * 100)
        }
        currentJob.Message = message
    }

    result, err := RunScan(cfg, progressFn)
    if err != nil {
        currentJob.Status = "error"
        currentJob.Message = "Ошибка: " + err.Error()
        return
    }

    // Сохраняем результат
    currentJob.Result = result
    currentJob.Status = "done"
    currentJob.Message = fmt.Sprintf("✅ Найдено секретов: %d", len(result.Secrets))
    currentJob.Progress = 100
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    
    // Отправляем SSE
    w.Write([]byte("data: "))
    json.NewEncoder(w).Encode(map[string]interface{}{
        "status":   currentJob.Status,
        "message":  currentJob.Message,
        "progress": currentJob.Progress,
        "total":    currentJob.TotalFiles,
        "scanned":  currentJob.Scanned,
        "result":   currentJob.Result,
    })
    w.Write([]byte("\n\n"))
}

func handleExport(w http.ResponseWriter, r *http.Request) {
    if currentJob.Result == nil {
        http.Error(w, "Нет результатов", http.StatusBadRequest)
        return
    }

    format := r.URL.Query().Get("format")
    if format == "" {
        format = "json"
    }

    timestamp := time.Now().Format("20060102_150405")
    filename := fmt.Sprintf("reports/scan_%s", timestamp)

    switch format {
    case "json":
        filename += ".json"
        SaveReport(currentJob.Result, filename)
        w.Header().Set("Content-Type", "application/json")
        w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filepath.Base(filename)))
        http.ServeFile(w, r, filename)

    case "csv":
        filename += ".csv"
        SaveCSV(currentJob.Result, filename)
        w.Header().Set("Content-Type", "text/csv")
        w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filepath.Base(filename)))
        http.ServeFile(w, r, filename)

    case "txt":
        filename += ".txt"
        SaveText(currentJob.Result, filename)
        w.Header().Set("Content-Type", "text/plain")
        w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filepath.Base(filename)))
        http.ServeFile(w, r, filename)

    default:
        http.Error(w, "Unsupported format", http.StatusBadRequest)
    }
}