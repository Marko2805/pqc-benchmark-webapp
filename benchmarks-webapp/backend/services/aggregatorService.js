const fs = require('fs-extra');
const path = require('path');
const csv = require('csv-parser');

class AggregatorService {
    /**
     * Agrège les résultats de tous les runners pour un benchmark
     */
    async aggregateResults(benchmarkId, outputDir) {
        console.log(`📊 Aggregating results for benchmark ${benchmarkId}`);

        try {
            // Vérifier que le dossier existe
            if (!await fs.pathExists(outputDir)) {
                throw new Error(`Output directory not found: ${outputDir}`);
            }

            // Lister tous les fichiers CSV dans le dossier
            const files = await fs.readdir(outputDir);
            const csvFiles = files.filter(file => file.endsWith('.csv'));

            console.log(`📄 Found ${csvFiles.length} CSV files: ${csvFiles.join(', ')}`);

            if (csvFiles.length === 0) {
                return {
                    benchmarkId,
                    status: 'no_results',
                    message: 'No CSV result files found',
                    data: {
                        summary: { total_algorithms: 0, total_runs: 0 },
                        by_language: {},
                        by_algorithm: {},
                        comparative: []
                    }
                };
            }

            // Charger et parser tous les fichiers CSV
            const allResults = [];
            const resultsByLanguage = {};

            for (const csvFile of csvFiles) {
                const filePath = path.join(outputDir, csvFile);
                console.log(`📖 Reading ${csvFile}...`);

                try {
                    const fileResults = await this.parseCsvFile(filePath);

                    // Déterminer le langage depuis le nom du fichier
                    let language = 'unknown';
                    if (csvFile.includes('python')) language = 'python';
                    else if (csvFile.includes('go')) language = 'go';
                    else if (csvFile.includes('rust')) language = 'rust';

                    // Ajouter le langage à chaque résultat
                    const resultsWithLanguage = fileResults.map(result => ({
                        ...result,
                        language: result.language || language
                    }));

                    allResults.push(...resultsWithLanguage);
                    resultsByLanguage[language] = resultsWithLanguage;

                    console.log(`✅ Loaded ${fileResults.length} results from ${csvFile} (${language})`);
                } catch (error) {
                    console.error(`❌ Error reading ${csvFile}:`, error.message);
                }
            }

            if (allResults.length === 0) {
                return {
                    benchmarkId,
                    status: 'no_data',
                    message: 'No valid data found in CSV files',
                    data: {
                        summary: { total_algorithms: 0, total_runs: 0 },
                        by_language: {},
                        by_algorithm: {},
                        comparative: []
                    }
                };
            }

            // Créer l'agrégation
            const aggregation = await this.createAggregation(allResults, resultsByLanguage);

            console.log(`📈 Aggregation complete: ${allResults.length} total results`);

            return {
                benchmarkId,
                status: 'success',
                timestamp: new Date().toISOString(),
                data: aggregation
            };

        } catch (error) {
            console.error(`❌ Aggregation error for ${benchmarkId}:`, error);
            return {
                benchmarkId,
                status: 'error',
                error: error.message,
                data: {
                    summary: { total_algorithms: 0, total_runs: 0 },
                    by_language: {},
                    by_algorithm: {},
                    comparative: []
                }
            };
        }
    }

    /**
     * Parse un fichier CSV et retourne les résultats
     */
    async parseCsvFile(filePath) {
        return new Promise((resolve, reject) => {
            const results = [];

            fs.createReadStream(filePath)
                .pipe(csv())
                .on('data', (data) => {
                    // Nettoyer et convertir les données numériques
                    const cleanedData = this.cleanCsvRow(data);
                    if (cleanedData) {
                        results.push(cleanedData);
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
     * Nettoie et valide une ligne CSV
     */
    cleanCsvRow(row) {
        try {
            // Fonction helper pour convertir en nombre
            const toNumber = (value) => {
                if (value === null || value === undefined || value === '') return null;
                const num = parseFloat(value);
                return isNaN(num) ? null : num;
            };

            const toInteger = (value) => {
                if (value === null || value === undefined || value === '') return null;
                const num = parseInt(value);
                return isNaN(num) ? null : num;
            };

            return {
                algorithm: row.algorithm || '',
                type: row.type || '',
                subtype: row.subtype || '',
                language: row.language || '',
                input_type: row.input_type || '',
                input_size_bytes: toInteger(row.input_size_bytes),

                // Temps de génération de clés
                keygen_avg: toNumber(row.keygen_avg),
                keygen_std: toNumber(row.keygen_std),

                // Signature
                sign_avg: toNumber(row.sign_avg),
                sign_std: toNumber(row.sign_std),
                verify_avg: toNumber(row.verify_avg),
                verify_std: toNumber(row.verify_std),

                // Chiffrement
                encrypt_avg: toNumber(row.encrypt_avg),
                encrypt_std: toNumber(row.encrypt_std),
                decrypt_avg: toNumber(row.decrypt_avg),
                decrypt_std: toNumber(row.decrypt_std),

                // Tailles
                public_key_size: toInteger(row.public_key_size),
                private_key_size: toInteger(row.private_key_size),
                signature_size: toInteger(row.signature_size),
                ciphertext_size: toInteger(row.ciphertext_size)
            };
        } catch (error) {
            console.warn(`⚠️ Error cleaning CSV row:`, error.message);
            return null;
        }
    }

    /**
     * Crée l'agrégation des données
     */
    async createAggregation(allResults, resultsByLanguage) {
        // Résumé général
        const summary = {
            total_algorithms: new Set(allResults.map(r => r.algorithm)).size,
            total_runs: allResults.length,
            languages: Object.keys(resultsByLanguage),
            algorithm_types: [...new Set(allResults.map(r => r.type))],
            subtypes: [...new Set(allResults.map(r => r.subtype))]
        };

        // Grouper par algorithme pour comparaison
        const byAlgorithm = {};
        allResults.forEach(result => {
            if (!byAlgorithm[result.algorithm]) {
                byAlgorithm[result.algorithm] = [];
            }
            byAlgorithm[result.algorithm].push(result);
        });

        // Créer les données comparatives
        const comparative = [];
        for (const [algorithm, results] of Object.entries(byAlgorithm)) {
            const algorithmComparison = {
                algorithm,
                type: results[0]?.type,
                subtype: results[0]?.subtype,
                languages: {}
            };

            // Grouper par langage
            const byLang = {};
            results.forEach(r => {
                if (!byLang[r.language]) byLang[r.language] = [];
                byLang[r.language].push(r);
            });

            // Calculer les moyennes par langage
            for (const [lang, langResults] of Object.entries(byLang)) {
                algorithmComparison.languages[lang] = this.calculateAverages(langResults);
            }

            comparative.push(algorithmComparison);
        }

        // Statistiques par langage
        const languageStats = {};
        for (const [language, results] of Object.entries(resultsByLanguage)) {
            languageStats[language] = {
                total_algorithms: results.length,
                algorithms: [...new Set(results.map(r => r.algorithm))],
                performance: this.calculateLanguagePerformance(results),
                key_sizes: this.calculateKeySizeStats(results),
                operation_times: this.calculateOperationStats(results)
            };
        }

        return {
            summary,
            by_language: languageStats,
            by_algorithm: byAlgorithm,
            comparative,
            raw_data: allResults
        };
    }

    /**
     * Calcule les moyennes pour un ensemble de résultats
     */
    calculateAverages(results) {
        if (!results || results.length === 0) return null;

        const validResults = results.filter(r => r);
        if (validResults.length === 0) return null;

        const avg = (values) => {
            const validValues = values.filter(v => v !== null && v !== undefined && !isNaN(v));
            return validValues.length > 0 ? validValues.reduce((a, b) => a + b, 0) / validValues.length : null;
        };

        const first = validResults[0];
        return {
            algorithm: first.algorithm,
            type: first.type,
            subtype: first.subtype,
            language: first.language,

            // Moyennes des temps
            keygen_avg: avg(validResults.map(r => r.keygen_avg)),
            sign_avg: avg(validResults.map(r => r.sign_avg)),
            verify_avg: avg(validResults.map(r => r.verify_avg)),
            encrypt_avg: avg(validResults.map(r => r.encrypt_avg)),
            decrypt_avg: avg(validResults.map(r => r.decrypt_avg)),

            // Tailles (prendre la première valeur valide)
            public_key_size: first.public_key_size,
            private_key_size: first.private_key_size,
            signature_size: first.signature_size,
            ciphertext_size: first.ciphertext_size,

            sample_count: validResults.length
        };
    }

    /**
     * Calcule les performances globales par langage
     */
    calculateLanguagePerformance(results) {
        const validResults = results.filter(r => r);
        if (validResults.length === 0) return null;

        // Calculer les temps totaux moyens
        const totalTimes = validResults.map(r => {
            let total = 0;
            if (r.keygen_avg) total += r.keygen_avg;
            if (r.sign_avg) total += r.sign_avg;
            if (r.verify_avg) total += r.verify_avg;
            if (r.encrypt_avg) total += r.encrypt_avg;
            if (r.decrypt_avg) total += r.decrypt_avg;
            return total;
        }).filter(t => t > 0);

        const avgTotalTime = totalTimes.length > 0
            ? totalTimes.reduce((a, b) => a + b, 0) / totalTimes.length
            : 0;

        return {
            average_total_time: avgTotalTime,
            fastest_algorithm: this.findFastestAlgorithm(validResults),
            slowest_algorithm: this.findSlowestAlgorithm(validResults)
        };
    }

    /**
     * Trouve l'algorithme le plus rapide
     */
    findFastestAlgorithm(results) {
        let fastest = null;
        let minTime = Infinity;

        results.forEach(r => {
            let totalTime = 0;
            if (r.keygen_avg) totalTime += r.keygen_avg;
            if (r.sign_avg) totalTime += r.sign_avg;
            if (r.verify_avg) totalTime += r.verify_avg;
            if (r.encrypt_avg) totalTime += r.encrypt_avg;
            if (r.decrypt_avg) totalTime += r.decrypt_avg;

            if (totalTime > 0 && totalTime < minTime) {
                minTime = totalTime;
                fastest = {
                    algorithm: r.algorithm,
                    total_time: totalTime
                };
            }
        });

        return fastest;
    }

    /**
     * Trouve l'algorithme le plus lent
     */
    findSlowestAlgorithm(results) {
        let slowest = null;
        let maxTime = 0;

        results.forEach(r => {
            let totalTime = 0;
            if (r.keygen_avg) totalTime += r.keygen_avg;
            if (r.sign_avg) totalTime += r.sign_avg;
            if (r.verify_avg) totalTime += r.verify_avg;
            if (r.encrypt_avg) totalTime += r.encrypt_avg;
            if (r.decrypt_avg) totalTime += r.decrypt_avg;

            if (totalTime > maxTime) {
                maxTime = totalTime;
                slowest = {
                    algorithm: r.algorithm,
                    total_time: totalTime
                };
            }
        });

        return slowest;
    }

    /**
     * Calcule les statistiques de taille de clés
     */
    calculateKeySizeStats(results) {
        const publicKeySizes = results.map(r => r.public_key_size).filter(s => s !== null);
        const privateKeySizes = results.map(r => r.private_key_size).filter(s => s !== null);

        return {
            public_key: {
                average: publicKeySizes.length > 0 ? publicKeySizes.reduce((a, b) => a + b, 0) / publicKeySizes.length : 0,
                min: publicKeySizes.length > 0 ? Math.min(...publicKeySizes) : 0,
                max: publicKeySizes.length > 0 ? Math.max(...publicKeySizes) : 0
            },
            private_key: {
                average: privateKeySizes.length > 0 ? privateKeySizes.reduce((a, b) => a + b, 0) / privateKeySizes.length : 0,
                min: privateKeySizes.length > 0 ? Math.min(...privateKeySizes) : 0,
                max: privateKeySizes.length > 0 ? Math.max(...privateKeySizes) : 0
            }
        };
    }

    /**
     * Calcule les statistiques d'opérations
     */
    calculateOperationStats(results) {
        const operations = ['keygen_avg', 'sign_avg', 'verify_avg', 'encrypt_avg', 'decrypt_avg'];
        const stats = {};

        operations.forEach(op => {
            const times = results.map(r => r[op]).filter(t => t !== null && t !== undefined);
            if (times.length > 0) {
                stats[op.replace('_avg', '')] = {
                    average: times.reduce((a, b) => a + b, 0) / times.length,
                    min: Math.min(...times),
                    max: Math.max(...times),
                    count: times.length
                };
            }
        });

        return stats;
    }

    /**
     * Génère un rapport comparatif entre langages
     */
    generateLanguageComparison(aggregatedData) {
        const comparison = {
            performance_ranking: [],
            key_size_comparison: {},
            operation_comparison: {}
        };

        // Classement des performances
        const languagePerfs = [];
        for (const [language, stats] of Object.entries(aggregatedData.by_language)) {
            if (stats.performance && stats.performance.average_total_time > 0) {
                languagePerfs.push({
                    language,
                    average_time: stats.performance.average_total_time,
                    algorithm_count: stats.total_algorithms
                });
            }
        }

        comparison.performance_ranking = languagePerfs.sort((a, b) => a.average_time - b.average_time);

        // Comparaison des tailles de clés par algorithme
        aggregatedData.comparative.forEach(comp => {
            const algorithm = comp.algorithm;
            comparison.key_size_comparison[algorithm] = {};

            for (const [lang, data] of Object.entries(comp.languages)) {
                if (data) {
                    comparison.key_size_comparison[algorithm][lang] = {
                        public_key_size: data.public_key_size,
                        private_key_size: data.private_key_size
                    };
                }
            }
        });

        // Comparaison des temps d'opération par algorithme
        aggregatedData.comparative.forEach(comp => {
            const algorithm = comp.algorithm;
            comparison.operation_comparison[algorithm] = {};

            for (const [lang, data] of Object.entries(comp.languages)) {
                if (data) {
                    comparison.operation_comparison[algorithm][lang] = {
                        keygen: data.keygen_avg,
                        sign: data.sign_avg,
                        verify: data.verify_avg,
                        encrypt: data.encrypt_avg,
                        decrypt: data.decrypt_avg
                    };
                }
            }
        });

        return comparison;
    }

    /**
     * Exporte les résultats agrégés en JSON
     */
    async exportAggregatedResults(benchmarkId, aggregatedData, outputDir) {
        try {
            const exportFile = path.join(outputDir, `aggregated_results_${benchmarkId}.json`);

            const exportData = {
                benchmark_id: benchmarkId,
                timestamp: new Date().toISOString(),
                aggregated_data: aggregatedData,
                language_comparison: this.generateLanguageComparison(aggregatedData)
            };

            await fs.writeFile(exportFile, JSON.stringify(exportData, null, 2));
            console.log(`📤 Aggregated results exported to: ${exportFile}`);

            return exportFile;
        } catch (error) {
            console.error(`❌ Error exporting aggregated results:`, error);
            throw error;
        }
    }

    /**
     * Obtient un résumé rapide des résultats
     */
    getResultsSummary(aggregatedData) {
        if (!aggregatedData || !aggregatedData.summary) {
            return {
                status: 'no_data',
                message: 'No aggregated data available'
            };
        }

        const summary = aggregatedData.summary;
        const topPerformers = {};

        // Trouver les meilleurs performers par catégorie
        if (aggregatedData.by_language) {
            for (const [language, stats] of Object.entries(aggregatedData.by_language)) {
                if (stats.performance && stats.performance.fastest_algorithm) {
                    if (!topPerformers[language]) topPerformers[language] = {};
                    topPerformers[language].fastest = stats.performance.fastest_algorithm;
                }
            }
        }

        return {
            status: 'success',
            total_algorithms: summary.total_algorithms,
            total_results: summary.total_runs,
            languages_tested: summary.languages,
            algorithm_types: summary.algorithm_types,
            top_performers: topPerformers,
            timestamp: new Date().toISOString()
        };
    }
}

module.exports = new AggregatorService();