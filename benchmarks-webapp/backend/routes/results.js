const express = require('express');
const router = express.Router();
const fs = require('fs-extra');
const path = require('path');
const csv = require('csv-parser');
const glob = require('glob');

class ResultsService {
    constructor() {
        // ✅ CORRECTION : Utiliser le même chemin que le serveur principal
        // Remonter de routes/ vers backend/ puis vers la racine du projet
        const projectRoot = path.resolve(__dirname, '..', '..');
        this.tempResultsPath = path.join(projectRoot, 'temp_results');
        this.exportsPath = path.join(projectRoot, 'exports');

        // Debug : afficher les chemins utilisés
        console.log('🔧 ResultsService initialized with paths:');
        console.log('📂 Project root:', projectRoot);
        console.log('📊 Temp results path:', this.tempResultsPath);
        console.log('📤 Exports path:', this.exportsPath);

        // Créer les dossiers s'ils n'existent pas
        this.ensureDirectories();
    }

    /**
     * Créer les dossiers nécessaires
     */
    async ensureDirectories() {
        try {
            await fs.ensureDir(this.tempResultsPath);
            await fs.ensureDir(this.exportsPath);
            console.log('✅ ResultsService directories ensured');
        } catch (error) {
            console.error('❌ Error creating directories:', error);
        }
    }

    /**
     * ✅ RÉCUPÈRE ET AGRÈGE LES RÉSULTATS D'UN BENCHMARK - VERSION CORRIGÉE
     */
    async getBenchmarkResults(benchmarkId) {
        console.log(`📊 Getting results for benchmark: ${benchmarkId}`);

        try {
            // 1. Trouver le répertoire du benchmark
            const benchmarkDir = await this.findBenchmarkDirectory(benchmarkId);
            if (!benchmarkDir) {
                throw new Error(`No results found for benchmark ${benchmarkId}`);
            }

            console.log(`📂 Using benchmark directory: ${benchmarkDir}`);

            // 2. Chercher d'abord le fichier JSON agrégé (priorité)
            const aggregatedFile = await this.findAggregatedFile(benchmarkDir, benchmarkId);

            if (aggregatedFile) {
                console.log(`📋 Found aggregated results file: ${path.basename(aggregatedFile)}`);
                return await this.loadAggregatedResults(aggregatedFile);
            }

            // 3. Fallback : lire les fichiers CSV individuels
            console.log(`📄 No aggregated file found, reading individual CSV files...`);
            return await this.loadAndAggregateCSVResults(benchmarkDir, benchmarkId);

        } catch (error) {
            console.error(`❌ Error getting benchmark results:`, error);
            throw error;
        }
    }

    /**
     * ✅ TROUVE LE RÉPERTOIRE DU BENCHMARK - VERSION AVEC DEBUG AMÉLIORÉ
     */
    async findBenchmarkDirectory(benchmarkId) {
        try {
            console.log(`🔍 Searching for benchmark directory with ID: ${benchmarkId}`);
            console.log(`📂 Base path: ${this.tempResultsPath}`);

            // Vérifier que le répertoire temp_results existe
            const tempExists = await fs.pathExists(this.tempResultsPath);
            console.log(`📁 temp_results exists: ${tempExists}`);

            if (!tempExists) {
                console.error(`❌ temp_results directory does not exist: ${this.tempResultsPath}`);
                return null;
            }

            // Patterns possibles pour les dossiers de benchmark
            const patterns = [
                path.join(this.tempResultsPath, `benchmark_${benchmarkId}_*`),
                path.join(this.tempResultsPath, `*${benchmarkId}*`),
                path.join(this.tempResultsPath, benchmarkId)
            ];

            console.log(`🔎 Search patterns:`, patterns);

            for (const pattern of patterns) {
                console.log(`🔍 Checking pattern: ${pattern}`);
                const matches = glob.sync(pattern);
                console.log(`📊 Matches found: ${matches.length}`, matches);

                if (matches.length > 0) {
                    // Prendre le plus récent si plusieurs matches
                    const sorted = matches.sort((a, b) => {
                        const statA = fs.statSync(a);
                        const statB = fs.statSync(b);
                        return statB.mtime - statA.mtime;
                    });

                    console.log(`✅ Using directory: ${sorted[0]}`);

                    // Vérifier le contenu du répertoire trouvé
                    try {
                        const files = await fs.readdir(sorted[0]);
                        console.log(`📄 Files in directory: ${files.join(', ')}`);
                    } catch (err) {
                        console.error(`❌ Error reading directory content:`, err);
                    }

                    return sorted[0];
                }
            }

            // Debug : lister TOUS les dossiers disponibles avec détails
            try {
                const availableDirs = await fs.readdir(this.tempResultsPath);
                console.log(`📋 Available directories in temp_results:`, availableDirs);

                // Pour chaque répertoire, afficher plus d'infos
                for (const dir of availableDirs) {
                    const dirPath = path.join(this.tempResultsPath, dir);
                    try {
                        const stat = await fs.stat(dirPath);
                        if (stat.isDirectory()) {
                            console.log(`📂 ${dir} - Created: ${stat.birthtime.toISOString()}`);

                            // Vérifier si ça contient notre benchmarkId
                            if (dir.includes(benchmarkId)) {
                                console.log(`🎯 Found matching directory: ${dir}`);
                                return dirPath;
                            }
                        }
                    } catch (statError) {
                        console.error(`❌ Error getting stats for ${dir}:`, statError);
                    }
                }
            } catch (readdirError) {
                console.error(`❌ Error reading temp_results directory:`, readdirError);
            }

            console.log(`❌ No matching directory found for benchmark ${benchmarkId}`);
            return null;

        } catch (error) {
            console.error(`❌ Error finding benchmark directory:`, error);
            return null;
        }
    }

    /**
     * ✅ TROUVE LE FICHIER AGRÉGÉ
     */
    async findAggregatedFile(benchmarkDir, benchmarkId) {
        try {
            const patterns = [
                path.join(benchmarkDir, `aggregated_results_${benchmarkId}.json`),
                path.join(benchmarkDir, `aggregated_*.json`),
                path.join(benchmarkDir, `*aggregated*.json`)
            ];

            for (const pattern of patterns) {
                const matches = glob.sync(pattern);
                if (matches.length > 0) {
                    const file = matches[0];
                    const stats = await fs.stat(file);

                    if (stats.size > 0) {
                        return file;
                    } else {
                        console.warn(`⚠️ Aggregated file ${file} is empty`);
                    }
                }
            }

            return null;

        } catch (error) {
            console.error(`Error finding aggregated file:`, error);
            return null;
        }
    }

    /**
     * ✅ CHARGE LES RÉSULTATS AGRÉGÉS DEPUIS JSON
     */
    async loadAggregatedResults(aggregatedFile) {
        try {
            const fileStats = await fs.stat(aggregatedFile);
            console.log(`📄 Loading aggregated file: ${fileStats.size} bytes`);

            const rawData = await fs.readJson(aggregatedFile);

            // Adapter la structure selon le format trouvé
            let data = null;

            if (rawData.aggregated_data) {
                data = rawData.aggregated_data;
            } else if (rawData.data) {
                data = rawData.data;
            } else if (rawData.summary || rawData.by_language) {
                data = rawData;
            } else {
                throw new Error('Unknown aggregated data format');
            }

            // Validation de la structure des données
            const result = {
                timestamp: rawData.timestamp || new Date().toISOString(),
                data: {
                    summary: data.summary || this.createEmptySummary(),
                    by_language: data.by_language || {},
                    all_results: data.all_results || [],
                    metadata: {
                        source: 'aggregated_file',
                        file: path.basename(aggregatedFile),
                        total_results: data.all_results?.length || 0,
                        languages: Object.keys(data.by_language || {}),
                        algorithms: this.extractUniqueAlgorithms(data.all_results || [])
                    }
                }
            };

            console.log(`✅ Loaded aggregated data:`, {
                totalResults: result.data.metadata.total_results,
                languages: result.data.metadata.languages,
                algorithms: result.data.metadata.algorithms.length
            });

            return result;

        } catch (error) {
            console.error(`Error loading aggregated results:`, error);
            throw error;
        }
    }

    /**
     * ✅ CHARGE ET AGRÈGE LES RÉSULTATS CSV
     */
    async loadAndAggregateCSVResults(benchmarkDir, benchmarkId) {
        try {
            // Trouver tous les fichiers CSV
            const csvFiles = await this.findCSVFiles(benchmarkDir);

            if (csvFiles.length === 0) {
                throw new Error(`No CSV files found in ${benchmarkDir}`);
            }

            console.log(`📊 Found ${csvFiles.length} CSV files:`, csvFiles.map(f => path.basename(f)));

            // Lire tous les fichiers CSV
            const allResults = [];
            const byLanguage = {};

            for (const csvFile of csvFiles) {
                try {
                    const results = await this.parseCSVFile(csvFile);

                    if (results.length > 0) {
                        const language = results[0].language || this.extractLanguageFromFilename(csvFile);

                        allResults.push(...results);
                        byLanguage[language] = {
                            results,
                            count: results.length,
                            file: path.basename(csvFile)
                        };

                        console.log(`✅ Loaded ${results.length} results from ${path.basename(csvFile)} (${language})`);
                    }

                } catch (error) {
                    console.error(`Error parsing ${csvFile}:`, error);
                    // Continuer avec les autres fichiers
                }
            }

            if (allResults.length === 0) {
                throw new Error('No valid results found in any CSV file');
            }

            // Créer le summary
            const summary = this.createSummaryFromResults(allResults);

            const result = {
                timestamp: new Date().toISOString(),
                data: {
                    summary,
                    by_language: byLanguage,
                    all_results: allResults,
                    metadata: {
                        source: 'csv_files',
                        total_results: allResults.length,
                        languages: Object.keys(byLanguage),
                        algorithms: this.extractUniqueAlgorithms(allResults),
                        csv_files: csvFiles.map(f => path.basename(f))
                    }
                }
            };

            console.log(`✅ Aggregated CSV results:`, {
                totalResults: result.data.metadata.total_results,
                languages: result.data.metadata.languages,
                algorithms: result.data.metadata.algorithms.length
            });

            return result;

        } catch (error) {
            console.error(`Error loading CSV results:`, error);
            throw error;
        }
    }

    /**
 * ✅ TROUVE LES FICHIERS CSV - FIXED for Windows compatibility
 */
    async findCSVFiles(benchmarkDir) {
        try {
            console.log(`🔍 Looking for CSV files in: ${benchmarkDir}`);

            // Vérifier que le répertoire existe
            if (!await fs.pathExists(benchmarkDir)) {
                console.log(`❌ Directory does not exist: ${benchmarkDir}`);
                return [];
            }

            // Lister tous les fichiers du répertoire
            const allFiles = await fs.readdir(benchmarkDir);
            console.log(`📋 All files in directory:`, allFiles);

            // FIXED: Use simple file filtering instead of glob on Windows
            const csvFiles = allFiles.filter(file => {
                const filename = file.toLowerCase();
                // Include only .csv files, exclude aggregated and summary files
                return filename.endsWith('.csv') &&
                    !filename.includes('aggregated') &&
                    !filename.includes('summary');
            });

            console.log(`📋 Found ${csvFiles.length} CSV files:`, csvFiles);

            // Return full paths
            return csvFiles.map(file => path.join(benchmarkDir, file));

        } catch (error) {
            console.error(`Error finding CSV files:`, error);
            return [];
        }
    }

    /**
     * ✅ PARSE UN FICHIER CSV
     */
    async parseCSVFile(csvFile) {
        return new Promise((resolve, reject) => {
            const results = [];

            fs.createReadStream(csvFile)
                .pipe(csv())
                .on('data', (row) => {
                    try {
                        // Nettoyer et convertir les données
                        const cleanRow = this.cleanCSVRow(row);
                        if (cleanRow && cleanRow.algorithm) {
                            results.push(cleanRow);
                        }
                    } catch (error) {
                        console.warn(`Error parsing CSV row in ${csvFile}:`, error);
                    }
                })
                .on('end', () => {
                    resolve(results);
                })
                .on('error', (error) => {
                    reject(error);
                });
        });
    }

    /**
     * ✅ NETTOIE UNE LIGNE CSV
     */
    cleanCSVRow(row) {
        const cleanRow = {};

        // Copier toutes les propriétés en nettoyant
        for (const [key, value] of Object.entries(row)) {
            const cleanKey = key.trim().toLowerCase();
            let cleanValue = value?.toString().trim() || '';

            // Convertir les nombres
            if (cleanKey.includes('_avg') || cleanKey.includes('_std') ||
                cleanKey.includes('size') || cleanKey.includes('bytes')) {
                cleanValue = parseFloat(cleanValue) || 0;
            } else if (cleanKey.includes('input_size_bytes') || cleanKey.includes('data_size')) {
                cleanValue = parseInt(cleanValue) || 0;
            }

            cleanRow[cleanKey] = cleanValue;
        }

        return cleanRow;
    }

    /**
     * ✅ EXTRAIT LE LANGAGE DU NOM DE FICHIER
     */
    extractLanguageFromFilename(filename) {
        const basename = path.basename(filename).toLowerCase();

        if (basename.includes('python')) return 'python';
        if (basename.includes('go')) return 'go';
        if (basename.includes('rust')) return 'rust';

        return 'unknown';
    }

    /**
     * ✅ CRÉE UN SUMMARY DEPUIS LES RÉSULTATS
     */
    createSummaryFromResults(results) {
        const languages = [...new Set(results.map(r => r.language))];
        const algorithms = this.extractUniqueAlgorithms(results);

        return {
            total_runs: results.length,
            languages: languages.length,
            algorithms: algorithms.length,
            algorithm_list: algorithms,
            language_list: languages,
            avg_keygen_time: this.calculateAverage(results, 'keygen_avg'),
            avg_sign_time: this.calculateAverage(results, 'sign_avg'),
            avg_verify_time: this.calculateAverage(results, 'verify_avg'),
            avg_encrypt_time: this.calculateAverage(results, 'encrypt_avg'),
            avg_decrypt_time: this.calculateAverage(results, 'decrypt_avg')
        };
    }

    /**
     * ✅ CRÉE UN SUMMARY VIDE
     */
    createEmptySummary() {
        return {
            total_runs: 0,
            languages: 0,
            algorithms: 0,
            algorithm_list: [],
            language_list: [],
            avg_keygen_time: 0,
            avg_sign_time: 0,
            avg_verify_time: 0,
            avg_encrypt_time: 0,
            avg_decrypt_time: 0
        };
    }

    /**
     * ✅ EXTRAIT LES ALGORITHMES UNIQUES
     */
    extractUniqueAlgorithms(results) {
        return [...new Set(results.map(r => r.algorithm))].filter(Boolean);
    }

    /**
     * ✅ CALCULE LA MOYENNE D'UN CHAMP
     */
    calculateAverage(results, field) {
        const values = results.map(r => parseFloat(r[field]) || 0).filter(v => v > 0);
        return values.length > 0 ? values.reduce((sum, v) => sum + v, 0) / values.length : 0;
    }

    /**
     * ✅ CONVERTIT EN CSV
     */
    convertToCSV(results) {
        if (!results || results.length === 0) {
            return 'No data available';
        }

        // Headers
        const headers = Object.keys(results[0]);
        let csv = headers.join(',') + '\n';

        // Rows
        for (const result of results) {
            const row = headers.map(header => {
                const value = result[header];
                // Échapper les virgules et guillemets
                if (typeof value === 'string' && (value.includes(',') || value.includes('"'))) {
                    return `"${value.replace(/"/g, '""')}"`;
                }
                return value;
            });
            csv += row.join(',') + '\n';
        }

        return csv;
    }

    /**
     * ✅ ANALYSE SPÉCIFIQUE KEM
     */
    async getKEMAnalysis(benchmarkId) {
        try {
            const results = await this.getBenchmarkResults(benchmarkId);
            const kemResults = results.data.all_results.filter(r =>
                r.type === 'Classical' && r.subtype === 'KEM' ||
                r.type === 'Post-Quantum' && r.subtype === 'KEM'
            );

            const analysis = {};

            // Grouper par algorithme
            const byAlgorithm = {};
            kemResults.forEach(result => {
                if (!byAlgorithm[result.algorithm]) {
                    byAlgorithm[result.algorithm] = [];
                }
                byAlgorithm[result.algorithm].push(result);
            });

            // Analyser chaque algorithme
            Object.entries(byAlgorithm).forEach(([algorithm, results]) => {
                analysis[algorithm] = {
                    count: results.length,
                    avg_keygen_time: this.calculateAverage(results, 'keygen_avg'),
                    avg_encrypt_time: this.calculateAverage(results, 'encrypt_avg'),
                    avg_decrypt_time: this.calculateAverage(results, 'decrypt_avg'),
                    avg_public_key_size: this.calculateAverage(results, 'public_key_size'),
                    avg_private_key_size: this.calculateAverage(results, 'private_key_size'),
                    avg_ciphertext_size: this.calculateAverage(results, 'ciphertext_size'),
                    languages: results.map(r => r.language).filter((v, i, a) => a.indexOf(v) === i)
                };

                // Calculer l'overhead percentage si disponible
                if (results[0] && results[0].ciphertext_overhead_bytes) {
                    analysis[algorithm].overhead_percentage = {
                        avg: this.calculateAverage(results, 'ciphertext_overhead_bytes'),
                        relative: ((results[0].ciphertext_size / results[0].input_size_bytes) - 1) * 100
                    };
                }
            });

            return analysis;

        } catch (error) {
            console.error(`Error in KEM analysis:`, error);
            throw error;
        }
    }
}

// Créer une instance du service
const resultsService = new ResultsService();

// ✅ ROUTES EXPRESS
// GET /api/results/:benchmarkId - Get benchmark results
router.get('/:benchmarkId', async (req, res) => {
    try {
        const { benchmarkId } = req.params;

        console.log(`📊 Getting results for benchmark: ${benchmarkId}`);

        const results = await resultsService.getBenchmarkResults(benchmarkId);

        res.json({
            success: true,
            data: results.data,
            timestamp: results.timestamp
        });

    } catch (error) {
        console.error('❌ Error getting benchmark results:', error);

        res.status(404).json({
            success: false,
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

// GET /api/results/:benchmarkId/download - Download benchmark results
router.get('/:benchmarkId/download', async (req, res) => {
    try {
        const { benchmarkId } = req.params;
        const { format = 'csv' } = req.query;

        console.log(`📥 Downloading results for benchmark: ${benchmarkId} (format: ${format})`);

        const results = await resultsService.getBenchmarkResults(benchmarkId);

        let data;
        let contentType;

        if (format === 'json') {
            data = JSON.stringify(results.data, null, 2);
            contentType = 'application/json';
        } else {
            data = resultsService.convertToCSV(results.data.all_results);
            contentType = 'text/csv';
        }

        res.setHeader('Content-Type', contentType);
        res.setHeader('Content-Disposition', `attachment; filename="benchmark_${benchmarkId}_results.${format}"`);
        res.send(data);

    } catch (error) {
        console.error('❌ Error downloading benchmark results:', error);

        res.status(404).json({
            success: false,
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

// GET /api/results/:benchmarkId/summary - Get benchmark summary
router.get('/:benchmarkId/summary', async (req, res) => {
    try {
        const { benchmarkId } = req.params;

        const results = await resultsService.getBenchmarkResults(benchmarkId);

        res.json({
            success: true,
            data: {
                benchmarkId,
                summary: results.data.summary,
                languages: Object.keys(results.data.by_language || {}),
                timestamp: results.timestamp
            }
        });

    } catch (error) {
        console.error('❌ Error getting benchmark summary:', error);

        res.status(404).json({
            success: false,
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

// GET /api/results/:benchmarkId/kem-analysis - Get KEM specific analysis
router.get('/:benchmarkId/kem-analysis', async (req, res) => {
    try {
        const { benchmarkId } = req.params;

        console.log(`🔍 Getting KEM analysis for benchmark: ${benchmarkId}`);

        const kemAnalysis = await resultsService.getKEMAnalysis(benchmarkId);

        res.json({
            success: true,
            data: kemAnalysis,
            timestamp: new Date().toISOString()
        });

    } catch (error) {
        console.error('❌ Error getting KEM analysis:', error);

        res.status(404).json({
            success: false,
            error: error.message,
            timestamp: new Date().toISOString()
        });
    }
});

// ✅ EXPORTER LE ROUTER EXPRESS (pas le service)
module.exports = router;