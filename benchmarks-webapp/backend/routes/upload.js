const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs-extra');
const { v4: uuidv4 } = require('uuid');
const router = express.Router();

// Configuration Multer pour l'upload
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const uploadDir = './uploads';
        fs.ensureDirSync(uploadDir);
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        // Générer un nom unique avec timestamp et UUID
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const uniqueId = uuidv4().split('-')[0];
        const ext = path.extname(file.originalname);
        const name = path.basename(file.originalname, ext);

        // Limiter la longueur du nom
        const safeName = name.slice(0, 50).replace(/[^a-zA-Z0-9_-]/g, '_');
        const filename = `${timestamp}_${uniqueId}_${safeName}${ext}`;

        cb(null, filename);
    }
});

// Filtres de fichiers
const fileFilter = (req, file, cb) => {
    // Types de fichiers autorisés
    const allowedTypes = [
        'application/pdf',
        'text/plain',
        'text/csv',
        'application/json',
        'image/jpeg',
        'image/png',
        'image/gif',
        'application/msword',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'application/zip',
        'application/x-zip-compressed'
    ];

    if (allowedTypes.includes(file.mimetype)) {
        cb(null, true);
    } else {
        cb(new Error(`File type ${file.mimetype} not allowed. Allowed types: ${allowedTypes.join(', ')}`), false);
    }
};

// Configuration multer
const upload = multer({
    storage,
    fileFilter,
    limits: {
        fileSize: 10 * 1024 * 1024, // 10MB max
        files: 1 // Un seul fichier à la fois
    }
});

/**
 * POST /api/upload
 * Upload un fichier pour les benchmarks
 */
router.post('/', upload.single('file'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({
                error: 'No file uploaded',
                message: 'Please provide a file in the "file" field'
            });
        }

        const fileInfo = {
            id: uuidv4(),
            originalName: req.file.originalname,
            filename: req.file.filename,
            path: req.file.path,
            size: req.file.size,
            mimetype: req.file.mimetype,
            uploadedAt: new Date().toISOString()
        };

        // Analyser le fichier
        const stats = await fs.stat(req.file.path);
        const fileAnalysis = await analyzeFile(req.file.path, req.file.mimetype);

        const response = {
            success: true,
            message: 'File uploaded successfully',
            file: {
                ...fileInfo,
                analysis: fileAnalysis
            },
            usage: {
                benchmark_parameter: `"inputFile": "${req.file.path}"`,
                example_request: {
                    runs: 50,
                    algorithms: 'classical,postquantum',
                    languages: ['python', 'go', 'rust'],
                    inputFile: req.file.path
                }
            },
            next_steps: [
                'Use the file path in POST /api/benchmark',
                'File will be automatically cleaned up after 24 hours'
            ]
        };

        console.log(`📤 File uploaded: ${req.file.originalname} (${req.file.size} bytes)`);
        res.status(201).json(response);

    } catch (error) {
        console.error('Upload error:', error);

        // Nettoyer le fichier en cas d'erreur
        if (req.file && req.file.path) {
            try {
                await fs.remove(req.file.path);
            } catch (cleanupError) {
                console.error('Error cleaning up file:', cleanupError);
            }
        }

        res.status(500).json({
            error: 'Upload failed',
            message: error.message
        });
    }
});

/**
 * GET /api/upload/info/:filename
 * Récupère les informations d'un fichier uploadé
 */
router.get('/info/:filename', async (req, res) => {
    try {
        const { filename } = req.params;
        const filePath = path.join('./uploads', filename);

        // Vérifier si le fichier existe
        if (!await fs.pathExists(filePath)) {
            return res.status(404).json({
                error: 'File not found',
                message: `File ${filename} does not exist or has been cleaned up`
            });
        }

        const stats = await fs.stat(filePath);
        const analysis = await analyzeFile(filePath);

        res.json({
            success: true,
            file: {
                filename,
                path: filePath,
                size: stats.size,
                uploadedAt: stats.birthtime,
                lastModified: stats.mtime,
                analysis
            }
        });

    } catch (error) {
        console.error('Error getting file info:', error);
        res.status(500).json({
            error: 'Internal Server Error',
            message: error.message
        });
    }
});

/**
 * DELETE /api/upload/:filename
 * Supprime un fichier uploadé
 */
router.delete('/:filename', async (req, res) => {
    try {
        const { filename } = req.params;
        const filePath = path.join('./uploads', filename);

        if (!await fs.pathExists(filePath)) {
            return res.status(404).json({
                error: 'File not found',
                message: `File ${filename} does not exist`
            });
        }

        await fs.remove(filePath);
        console.log(`🗑️ File deleted: ${filename}`);

        res.json({
            success: true,
            message: `File ${filename} deleted successfully`
        });

    } catch (error) {
        console.error('Error deleting file:', error);
        res.status(500).json({
            error: 'Internal Server Error',
            message: error.message
        });
    }
});

/**
 * GET /api/upload
 * Liste tous les fichiers uploadés
 */
router.get('/', async (req, res) => {
    try {
        const uploadDir = './uploads';
        await fs.ensureDir(uploadDir);

        const files = await fs.readdir(uploadDir);
        const fileInfos = [];

        for (const filename of files) {
            try {
                const filePath = path.join(uploadDir, filename);
                const stats = await fs.stat(filePath);

                fileInfos.push({
                    filename,
                    size: stats.size,
                    uploadedAt: stats.birthtime,
                    lastModified: stats.mtime
                });
            } catch (error) {
                console.error(`Error reading file ${filename}:`, error);
            }
        }

        res.json({
            success: true,
            total: fileInfos.length,
            files: fileInfos.sort((a, b) => new Date(b.uploadedAt) - new Date(a.uploadedAt))
        });

    } catch (error) {
        console.error('Error listing files:', error);
        res.status(500).json({
            error: 'Internal Server Error',
            message: error.message
        });
    }
});

/**
 * Analyse un fichier uploadé
 */
async function analyzeFile(filePath, mimetype = null) {
    try {
        const stats = await fs.stat(filePath);
        const analysis = {
            size_bytes: stats.size,
            size_human: formatBytes(stats.size),
            estimated_benchmark_time: estimateBenchmarkTime(stats.size),
            suitability: analyzeSuitability(stats.size, mimetype)
        };

        // Lecture du début du fichier pour détecter le type de contenu
        if (stats.size > 0) {
            const buffer = Buffer.alloc(Math.min(1024, stats.size));
            const fd = await fs.open(filePath, 'r');
            await fd.read(buffer, 0, buffer.length, 0);
            await fd.close();

            analysis.content_preview = detectContentType(buffer, mimetype);
        }

        return analysis;

    } catch (error) {
        console.error('Error analyzing file:', error);
        return {
            error: 'Analysis failed',
            message: error.message
        };
    }
}

/**
 * Formate la taille en bytes en format humain
 */
function formatBytes(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/**
 * Estime le temps de benchmark
 */
function estimateBenchmarkTime(sizeBytes) {
    // Estimation basée sur les tests précédents
    const baseTime = 30; // 30s minimum
    const sizeFactorTime = Math.ceil(sizeBytes / 1000) * 0.1; // 0.1s par KB
    const total = baseTime + sizeFactorTime;

    return `~${Math.ceil(total)}s per runner (${Math.ceil(total * 3)}s total for 3 runners)`;
}

/**
 * Analyse la pertinence du fichier pour les benchmarks
 */
function analyzeSuitability(sizeBytes, mimetype) {
    const suitability = {
        score: 0,
        reasons: [],
        recommendations: []
    };

    // Analyse de la taille
    if (sizeBytes < 100) {
        suitability.score += 2;
        suitability.reasons.push('Very small file - may not show meaningful performance differences');
        suitability.recommendations.push('Consider using --input-size for larger test data');
    } else if (sizeBytes < 1000) {
        suitability.score += 5;
        suitability.reasons.push('Small file - good for quick tests');
    } else if (sizeBytes < 10000) {
        suitability.score += 8;
        suitability.reasons.push('Medium file - good balance for benchmarking');
    } else if (sizeBytes < 100000) {
        suitability.score += 10;
        suitability.reasons.push('Large file - excellent for performance analysis');
    } else {
        suitability.score += 7;
        suitability.reasons.push('Very large file - may cause long benchmark times');
        suitability.recommendations.push('Consider using fewer runs for faster results');
    }

    // Analyse du type de fichier
    if (mimetype) {
        if (mimetype.includes('pdf')) {
            suitability.score += 3;
            suitability.reasons.push('PDF document - realistic use case for cryptography');
        } else if (mimetype.includes('text')) {
            suitability.score += 2;
            suitability.reasons.push('Text file - simple and predictable content');
        } else if (mimetype.includes('image')) {
            suitability.score += 3;
            suitability.reasons.push('Image file - binary content, good for crypto testing');
        } else if (mimetype.includes('zip')) {
            suitability.score += 4;
            suitability.reasons.push('Archive file - compressed content, interesting for crypto analysis');
        }
    }

    suitability.score = Math.min(10, suitability.score);
    return suitability;
}

/**
 * Détecte le type de contenu
 */
function detectContentType(buffer, mimetype) {
    const preview = {
        type: 'unknown',
        is_text: false,
        is_binary: false,
        sample: null
    };

    // Vérifier si c'est du texte
    let textChars = 0;
    for (let i = 0; i < Math.min(100, buffer.length); i++) {
        const byte = buffer[i];
        if ((byte >= 32 && byte <= 126) || byte === 9 || byte === 10 || byte === 13) {
            textChars++;
        }
    }

    if (textChars > buffer.length * 0.8) {
        preview.is_text = true;
        preview.type = 'text';
        preview.sample = buffer.toString('utf8', 0, Math.min(100, buffer.length));
    } else {
        preview.is_binary = true;
        preview.type = 'binary';
        preview.sample = `Binary content (${buffer.length} bytes analyzed)`;
    }

    // Ajouter info MIME type si disponible
    if (mimetype) {
        preview.mime_type = mimetype;
    }

    return preview;
}

// Gestion d'erreurs Multer
router.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) {
        if (error.code === 'LIMIT_FILE_SIZE') {
            return res.status(400).json({
                error: 'File too large',
                message: 'File size must be less than 10MB'
            });
        }
        if (error.code === 'LIMIT_FILE_COUNT') {
            return res.status(400).json({
                error: 'Too many files',
                message: 'Only one file can be uploaded at a time'
            });
        }
    }

    return res.status(400).json({
        error: 'Upload error',
        message: error.message
    });
});

module.exports = router;