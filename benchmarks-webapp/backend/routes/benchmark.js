const express = require('express');
const router = express.Router();
const runnerService = require('../services/runnerService');

/**
 * POST /api/benchmark
 * Lance un nouveau benchmark avec configuration personnalisée
 */
router.post('/', async (req, res) => {
    try {
        console.log('🚀 Starting benchmark with config:', req.body);

        const {
            runs = 50,
            algorithms = ['RSA-KEM', 'ML-KEM'],
            languages = ['python', 'go', 'rust'],
            inputText,
            inputFile,
            inputSize = 1024,
            dataType = 'random'
        } = req.body;

        // Validation des paramètres
        if (!Array.isArray(algorithms) || algorithms.length === 0) {
            return res.status(400).json({
                error: 'Invalid algorithms',
                message: 'At least one algorithm must be specified'
            });
        }

        if (!Array.isArray(languages) || languages.length === 0) {
            return res.status(400).json({
                error: 'Invalid languages',
                message: 'At least one language must be specified'
            });
        }

        if (runs < 1 || runs > 1000) {
            return res.status(400).json({
                error: 'Invalid runs count',
                message: 'Runs must be between 1 and 1000'
            });
        }

        // Validation des algorithmes
        const validAlgorithms = [
            'RSA-KEM', 'RSA-PSS', 'ECDH', 'Ed25519',
            'ML-KEM', 'ML-DSA', 'Falcon', 'SPHINCS+',
            'classical', 'postquantum', 'all'
        ];

        const invalidAlgorithms = algorithms.filter(algo => !validAlgorithms.includes(algo));
        if (invalidAlgorithms.length > 0) {
            return res.status(400).json({
                error: 'Invalid algorithms',
                message: `Invalid algorithms: ${invalidAlgorithms.join(', ')}. Valid options: ${validAlgorithms.join(', ')}`
            });
        }

        // Validation des langages
        const validLanguages = ['python', 'go', 'rust'];
        const invalidLanguages = languages.filter(lang => !validLanguages.includes(lang));
        if (invalidLanguages.length > 0) {
            return res.status(400).json({
                error: 'Invalid languages',
                message: `Invalid languages: ${invalidLanguages.join(', ')}. Valid options: ${validLanguages.join(', ')}`
            });
        }

        // Construire la configuration - CONVERSION POUR COMPATIBILITÉ
        const config = {
            runs: parseInt(runs),
            algorithms: Array.isArray(algorithms) ? algorithms.join(',') : algorithms, // ← Conversion array → string
            languages,
            inputText,
            inputFile,
            inputSize: inputSize ? parseInt(inputSize) : undefined,
            dataType
        };

        console.log('📝 Processed config for runnerService:', config);

        // Lancer le benchmark
        const benchmarkResult = await runnerService.startBenchmark(config);

        // Vérifier si le benchmark a démarré avec succès
        if (!benchmarkResult.success) {
            return res.status(500).json({
                error: 'Failed to start benchmark',
                message: benchmarkResult.error || 'Unknown error'
            });
        }

        // Retourner la réponse avec la bonne structure
        res.json({
            success: true,
            benchmarkId: benchmarkResult.benchmarkId,
            message: benchmarkResult.message || 'Benchmark started successfully',
            outputDir: benchmarkResult.outputDir,
            config: {
                ...config,
                algorithms: algorithms // ← Retourner l'array original au frontend
            }
        });

    } catch (error) {
        console.error('❌ Error starting benchmark:', error);
        res.status(500).json({
            error: 'Failed to start benchmark',
            message: error.message
        });
    }
});

/**
 * GET /api/benchmark/:id
 * Obtient le statut et le progrès d'un benchmark
 */
router.get('/:id', (req, res) => {
    try {
        const benchmarkId = req.params.id;
        const status = runnerService.getBenchmarkStatus(benchmarkId);

        if (!status) {
            return res.status(404).json({
                error: 'Benchmark not found',
                message: `No benchmark found with ID: ${benchmarkId}`
            });
        }

        res.json({
            success: true,
            data: status
        });

    } catch (error) {
        console.error('❌ Error getting benchmark status:', error);
        res.status(500).json({
            error: 'Failed to get benchmark status',
            message: error.message
        });
    }
});

/**
 * DELETE /api/benchmark/:id
 * Annule un benchmark en cours
 */
router.delete('/:id', async (req, res) => {
    try {
        const benchmarkId = req.params.id;
        const result = await runnerService.cancelBenchmark(benchmarkId);

        res.json({
            success: true,
            message: `Benchmark ${benchmarkId} cancelled`
        });

    } catch (error) {
        console.error('❌ Error cancelling benchmark:', error);
        res.status(500).json({
            error: 'Failed to cancel benchmark',
            message: error.message
        });
    }
});

/**
 * GET /api/benchmark
 * Liste tous les benchmarks actifs
 */
router.get('/', (req, res) => {
    try {
        // TODO: Implémenter la liste des benchmarks actifs
        res.json({
            success: true,
            benchmarks: [],
            message: 'Feature not yet implemented'
        });

    } catch (error) {
        console.error('❌ Error listing benchmarks:', error);
        res.status(500).json({
            error: 'Failed to list benchmarks',
            message: error.message
        });
    }
});

/**
 * POST /api/benchmark/:id/export
 * Exporte les résultats d'un benchmark
 */
router.post('/:id/export', async (req, res) => {
    try {
        const benchmarkId = req.params.id;
        const { format = 'json' } = req.body;

        // TODO: Implémenter l'export des résultats
        res.json({
            success: true,
            message: `Export feature for ${format} format not yet implemented`,
            benchmarkId
        });

    } catch (error) {
        console.error('❌ Error exporting benchmark:', error);
        res.status(500).json({
            error: 'Failed to export benchmark',
            message: error.message
        });
    }
});

module.exports = router;