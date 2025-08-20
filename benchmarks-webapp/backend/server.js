const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const cors = require('cors');
const helmet = require('helmet');
const compression = require('compression');
const path = require('path');
const fs = require('fs-extra');

// Import routes
const benchmarkRoutes = require('./routes/benchmark');
const uploadRoutes = require('./routes/upload');
const resultsRoutes = require('./routes/results'); // NEW

// Import services
const websocketService = require('./services/websocketService');

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

// Configuration
const PORT = process.env.PORT || 3001;
const API_PREFIX = '/api';

// Middleware de sécurité et performance
app.use(helmet());
app.use(compression());
app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// Middleware de logging
app.use((req, res, next) => {
    console.log(`${new Date().toISOString()} - ${req.method} ${req.path}`);
    next();
});

// Créer les dossiers nécessaires
const createDirectories = async () => {
    const dirs = [
        './temp_results',
        './uploads',
        './exports'
    ];

    for (const dir of dirs) {
        await fs.ensureDir(dir);
    }
    console.log('✅ Directories created/verified');
};

// Initialisation WebSocket
websocketService.initialize(io);

// Routes API
app.use(`${API_PREFIX}/benchmark`, benchmarkRoutes);
app.use(`${API_PREFIX}/upload`, uploadRoutes);
app.use(`${API_PREFIX}/results`, resultsRoutes); // NEW

// Route de santé
app.get('/health', (req, res) => {
    res.json({
        status: 'OK',
        timestamp: new Date().toISOString(),
        uptime: process.uptime(),
        version: '1.0.0',
        runners: {
            python: 'webapp_runner.py',
            go: 'webapp_runner.go',
            rust: 'webapp_runner (Rust binary)'
        }
    });
});

// Route d'information
app.get(`${API_PREFIX}/info`, (req, res) => {
    res.json({
        name: 'Benchmarks WebApp Backend',
        version: '1.0.0',
        description: 'Backend API for orchestrating Python, Go, and Rust cryptographic benchmarks',
        endpoints: {
            'POST /api/benchmark': 'Start benchmark with custom configuration',
            'POST /api/upload': 'Upload file for benchmarking',
            'GET /api/benchmark/:id': 'Get benchmark status and progress',
            'GET /api/results/:id': 'Get aggregated benchmark results',
            'GET /api/results/:id/download': 'Download benchmark results as CSV',
            'GET /api/results/:id/summary': 'Get benchmark summary',
            'WebSocket': 'Real-time progress updates'
        },
        supported_algorithms: {
            classical: ['RSA-KEM', 'RSA-PSS', 'ECDH', 'Ed25519'],
            postquantum: ['ML-KEM', 'ML-DSA', 'Falcon', 'SPHINCS+']
        },
        runners: ['Python', 'Go', 'Rust']
    });
});

// Gestion d'erreurs globales
app.use((err, req, res, next) => {
    console.error('Error:', err);
    res.status(500).json({
        error: 'Internal Server Error',
        message: err.message,
        timestamp: new Date().toISOString()
    });
});

// Route 404
app.use('*', (req, res) => {
    res.status(404).json({
        error: 'Not Found',
        message: `Route ${req.originalUrl} not found`,
        available_endpoints: [
            'GET /health',
            'GET /api/info',
            'POST /api/benchmark',
            'POST /api/upload',
            'GET /api/benchmark/:id',
            'GET /api/results/:id',
            'GET /api/results/:id/download',
            'GET /api/results/:id/summary'
        ]
    });
});

// Nettoyage périodique des fichiers temporaires (toutes les heures)
const cleanupTempFiles = async () => {
    try {
        const tempDir = './temp_results';
        const files = await fs.readdir(tempDir);
        const now = Date.now();
        const maxAge = 60 * 60 * 1000; // 1 heure

        for (const file of files) {
            const filePath = path.join(tempDir, file);
            const stats = await fs.stat(filePath);
            if (now - stats.mtime.getTime() > maxAge) {
                await fs.remove(filePath);
                console.log(`🗑️ Cleaned up old temp file: ${file}`);
            }
        }
    } catch (error) {
        console.error('Cleanup error:', error);
    }
};

// Démarrage du serveur
const startServer = async () => {
    try {
        await createDirectories();

        server.listen(PORT, () => {
            console.log('\n🚀 Benchmarks WebApp Backend Started!');
            console.log(`📍 Server running on http://localhost:${PORT}`);
            console.log(`📊 API endpoints available at http://localhost:${PORT}/api`);
            console.log(`🔌 WebSocket enabled for real-time updates`);
            console.log(`📁 Temporary files: ./temp_results/`);
            console.log(`📤 Uploads directory: ./uploads/`);
            console.log(`📋 Exports directory: ./exports/`);
            console.log('\n✅ Ready to orchestrate Python, Go, and Rust runners!');
            console.log('\nTest with:');
            console.log(`  curl http://localhost:${PORT}/health`);
            console.log(`  curl http://localhost:${PORT}/api/info`);
        });

        // Démarrer le nettoyage périodique
        setInterval(cleanupTempFiles, 60 * 60 * 1000); // Toutes les heures

    } catch (error) {
        console.error('❌ Failed to start server:', error);
        process.exit(1);
    }
};

// Gestion propre de l'arrêt
process.on('SIGTERM', () => {
    console.log('\n🛑 SIGTERM received, shutting down gracefully...');
    server.close(() => {
        console.log('✅ Server closed');
        process.exit(0);
    });
});

process.on('SIGINT', () => {
    console.log('\n🛑 SIGINT received, shutting down gracefully...');
    server.close(() => {
        console.log('✅ Server closed');
        process.exit(0);
    });
});

startServer();