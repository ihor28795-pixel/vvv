// app.js - Логика интерфейса
document.addEventListener('DOMContentLoaded', function() {
    const form = document.getElementById('scanForm');
    const statusCard = document.getElementById('statusCard');
    const resultsCard = document.getElementById('resultsCard');
    const statusMessage = document.getElementById('statusMessage');
    const progressFill = document.getElementById('progressFill');
    const progressText = document.getElementById('progressText');
    let statusInterval = null;

    form.addEventListener('submit', async function(e) {
        e.preventDefault();
        
        const data = {
            host: document.getElementById('host').value,
            port: parseInt(document.getElementById('port').value),
            username: document.getElementById('username').value,
            password: document.getElementById('password').value,
            protocol: document.getElementById('protocol').value,
            path: document.getElementById('path').value || '/',
            workers: parseInt(document.getElementById('workers').value) || 10,
            maxDepth: parseInt(document.getElementById('depth').value) || 5
        };

        statusCard.style.display = 'block';
        resultsCard.style.display = 'none';
        statusMessage.textContent = '⏳ Запуск сканирования...';
        progressFill.style.width = '0%';
        progressText.textContent = '0%';

        const btn = form.querySelector('button');
        btn.disabled = true;
        btn.textContent = '⏳ Сканирование...';

        try {
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(data)
            });

            if (!response.ok) {
                throw new Error(await response.text());
            }

            // Начинаем получать статус
            if (statusInterval) {
                clearInterval(statusInterval);
            }
            statusInterval = setInterval(getStatus, 1000);

        } catch (error) {
            statusMessage.textContent = '❌ Ошибка: ' + error.message;
            btn.disabled = false;
            btn.textContent = '🔍 Начать сканирование';
        }
    });

    async function getStatus() {
        try {
            const response = await fetch('/api/status');
            const data = await response.json();

            statusMessage.textContent = data.message;
            progressFill.style.width = data.progress + '%';
            progressText.textContent = data.progress + '%';

            if (data.status === 'done') {
                clearInterval(statusInterval);
                document.querySelector('.btn-primary').disabled = false;
                document.querySelector('.btn-primary').textContent = '🔄 Сканировать снова';
                showResults(data.result);
            }

            if (data.status === 'error') {
                clearInterval(statusInterval);
                document.querySelector('.btn-primary').disabled = false;
                document.querySelector('.btn-primary').textContent = '🔍 Начать сканирование';
                statusMessage.textContent = '❌ ' + data.message;
            }

        } catch (error) {
            console.error('Status error:', error);
        }
    }

    function showResults(data) {
        resultsCard.style.display = 'block';
        
        document.getElementById('totalFiles').textContent = data.total_files || 0;
        document.getElementById('secretsFound').textContent = data.secrets ? data.secrets.length : 0;
        document.getElementById('suspiciousFound').textContent = data.suspicious ? data.suspicious.length : 0;
        
        const duration = data.duration || 0;
        const seconds = Math.floor(duration / 1000000000);
        const minutes = Math.floor(seconds / 60);
        document.getElementById('scanTime').textContent = 
            minutes > 0 ? `${minutes}m ${seconds % 60}s` : `${seconds}s`;

        // Секреты
        const secretsContainer = document.getElementById('secretsContainer');
        secretsContainer.innerHTML = '';
        if (data.secrets && data.secrets.length > 0) {
            data.secrets.slice(0, 20).forEach(s => {
                const div = document.createElement('div');
                div.className = 'secret-item';
                div.innerHTML = `
                    <div>
                        <strong>${s.file}</strong>
                        <div class="secret-value">${s.value}</div>
                    </div>
                    <span class="secret-type">${s.type}</span>
                `;
                secretsContainer.appendChild(div);
            });
            if (data.secrets.length > 20) {
                secretsContainer.innerHTML += `<div class="secret-item"><em>... и еще ${data.secrets.length - 20}</em></div>`;
            }
        } else {
            secretsContainer.innerHTML = '<div class="secret-item">✅ Секретов не найдено</div>';
        }

        // Подозрительные
        const suspContainer = document.getElementById('suspiciousContainer');
        suspContainer.innerHTML = '';
        if (data.suspicious && data.suspicious.length > 0) {
            data.suspicious.slice(0, 20).forEach(file => {
                const div = document.createElement('div');
                div.className = 'suspicious-item';
                div.innerHTML = `<span>📄 ${file}</span><span class="secret-type warning">Подозрительный</span>`;
                suspContainer.appendChild(div);
            });
            if (data.suspicious.length > 20) {
                suspContainer.innerHTML += `<div class="suspicious-item"><em>... и еще ${data.suspicious.length - 20}</em></div>`;
            }
        } else {
            suspContainer.innerHTML = '<div class="suspicious-item">✅ Подозрительных файлов не найдено</div>';
        }
    }

    window.exportReport = function(format) {
        window.location.href = `/api/export?format=${format}`;
    };
});