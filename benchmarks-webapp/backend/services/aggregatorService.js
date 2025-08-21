/**
 * Service d'agrégation des résultats de benchmarks
 * Corrigé pour calculer correctement les statistiques globales
 */
const fs = require('fs').promises;
const path = require('path');
const Papa = require('papaparse');

class AggregatorService {
    constructor() {
        this.tempResultsPath = path.resolve('./temp_results');
    }

    /**
     * ✅ AGRÈGE LES RÉSULTATS DE PLUSIEURS FICHIERS CSV
     */
    async aggregateResults(benchmarkDirectory) {
        try {
            console.log(`📊 Aggregating results from: ${benchmarkDirectory}`);

            // Lire tous les fichiers CSV
            const files = await fs.readdir(benchmarkDirectory);
            const csvFiles = files.filter(file => file.endsWith('.csv') && !file.includes('aggregated'));

            console.log(`📄 Found ${csvFiles.length} CSV files: ${csvFiles.join(', ')}`);

            const allResults = [];
            const languageStats = {};

            // Traiter chaque fichier CSV
            for (const csvFile of csvFiles) {
                const language = this.extractLanguageFromFilename(csvFile);
                console.log(`📖 Reading ${csvFile}...`);

                const csvPath = path.join(benchmarkDirectory, csvFile);
                const csvContent = await fs.readFile(csvPath, 'utf8');

                const parsed = Papa.parse(csvContent, {
                    header: true,
                    skipEmptyLines: true,
                    dynamicTyping: true
                });

                if (parsed.errors.length > 0) {
                    console.warn(`⚠️ CSV parsing errors in ${csvFile}:`, parsed.errors);
                }

                // Nettoyer et normaliser les données
                const cleanedResults = parsed.data.map(row => this.cleanResult(row, language));
                allResults.push(...cleanedResults);

                console.log(`✅ Loaded ${cleanedResults.length} results from ${language}`);

                // Calculer les stats par langage
                languageStats[language] = this.calculateLanguageStats(cleanedResults);
            }

            console.log(`📈 Total results loaded: ${allResults.length}`);

            // Créer les données agrégées avec les bonnes statistiques
            const aggregatedData = {
                all_results: allResults,
                summary: this.createSummaryFromResults(allResults),
                by_language: this.organizeByLanguage(allResults),
                by_algorithm: this.organizeByAlgorithm(allResults),
                comparison: this.generateComparison(allResults),
                statistics: this.calculateGlobalStatistics(allResults),
                timestamp: new Date().toISOString()
            };

            return aggregatedData;

        } catch (error) {
            console.error(`❌ Error in aggregateResults:`, error);
            throw error;
        }
    }

    /**
     * ✅ CALCULE LES STATISTIQUES GLOBALES CORRECTEMENT
     */
    calculateGlobalStatistics(allResults) {
        if (!allResults || allResults.length === 0) {
            return {
                total_algorithms: 0,
                total_time: 0,
                total_languages: 0,
                total_results: 0,
                kem_algorithms: 0,
                signature_algorithms: 0,
                classical_algorithms: 0,
                post_quantum_algorithms: 0,
                avg_overhead: 0
            };
        }

        // Extraire les algorithmes uniques
        const uniqueAlgorithms = [...new Set(allResults.map(r => r.algorithm))].filter(Boolean);
        const uniqueLanguages = [...new Set(allResults.map(r => r.language))].filter(Boolean);

        // Calculer le temps total
        let totalTime = 0;
        allResults.forEach(result => {
            totalTime += (parseFloat(result.keygen_avg) || 0);
            totalTime += (parseFloat(result.sign_avg) || parseFloat(result.encrypt_avg) || 0);
            totalTime += (parseFloat(result.verify_avg) || parseFloat(result.decrypt_avg) || 0);
        });

        // Compter les types d'algorithmes
        const kemResults = allResults.filter(r =>
            r.subtype === 'KEM' ||
            (r.algorithm && (r.algorithm.includes('KEM') || r.algorithm.includes('ECDH') || r.algorithm.includes('Kyber')))
        );

        const signatureResults = allResults.filter(r =>
            r.subtype === 'Signature' ||
            (r.algorithm && (r.algorithm.includes('PSS') || r.algorithm.includes('Ed25519') ||
                r.algorithm.includes('Dilithium') || r.algorithm.includes('Falcon') || r.algorithm.includes('SPHINCS')))
        );

        const classicalResults = allResults.filter(r => r.type === 'Classical');
        const postQuantumResults = allResults.filter(r => r.type === 'Post-Quantum');

        // Calculer l'overhead moyen pour les KEM
        const avgOverhead = kemResults.length > 0
            ? kemResults.reduce((sum, r) => sum + (parseFloat(r.ciphertext_overhead_bytes) || 0), 0) / kemResults.length
            : 0;

        return {
            total_algorithms: uniqueAlgorithms.length,
            total_time: totalTime,
            total_languages: uniqueLanguages.length,
            total_results: allResults.length,
            kem_algorithms: [...new Set(kemResults.map(r => r.algorithm))].length,
            signature_algorithms: [...new Set(signatureResults.map(r => r.algorithm))].length,
            classical_algorithms: [...new Set(classicalResults.map(r => r.algorithm))].length,
            post_quantum_algorithms: [...new Set(postQuantumResults.map(r => r.algorithm))].length,
            avg_overhead: avgOverhead,
            unique_algorithms: uniqueAlgorithms,
            unique_languages: uniqueLanguages
        };
    }

    /**
     * ✅ NETTOIE ET NORMALISE UN RÉSULTAT
     */
    cleanResult(row, language) {
        const cleanRow = {};

        // Normaliser les clés et valeurs
        Object.entries(row).forEach(([key, value]) => {
            // Nettoyer la clé
            const cleanKey = key.trim().toLowerCase().replace(/\s+/g, '_');

            // Nettoyer la valeur
            let cleanValue = value;
            if (typeof value === 'string') {
                cleanValue = value.trim();
                // Convertir les nombres
                if (/^\d*\.?\d+$/.test(cleanValue)) {
                    cleanValue = parseFloat(cleanValue);
                }
            }

            // Assigner la valeur nettoyée
            cleanRow[cleanKey] = cleanValue;
        });

        // Ajouter le langage si pas présent
        if (!cleanRow.language) {
            cleanRow.language = language;
        }

        // Normaliser les noms de champs communs
        const fieldMappings = {
            'keygen_avg': ['key_generation_avg', 'keygen_time', 'key_gen_avg'],
            'sign_avg': ['signing_avg', 'sign_time'],
            'verify_avg': ['verification_avg', 'verify_time'],
            'encrypt_avg': ['encryption_avg', 'encrypt_time', 'encapsulation_avg'],
            'decrypt_avg': ['decryption_avg', 'decrypt_time', 'decapsulation_avg']
        };

        Object.entries(fieldMappings).forEach(([standardName, variations]) => {
            variations.forEach(variation => {
                if (cleanRow[variation] !== undefined && cleanRow[standardName] === undefined) {
                    cleanRow[standardName] = cleanRow[variation];
                }
            });
        });

        return cleanRow;
    }

    /**
     * ✅ CRÉE UN SUMMARY DEPUIS LES RÉSULTATS
     */
    createSummaryFromResults(results) {
        if (!results || results.length === 0) {
            return this.createEmptySummary();
        }

        const statistics = this.calculateGlobalStatistics(results);

        return {
            total_runs: results.length,
            total_algorithms: statistics.total_algorithms,
            languages: statistics.total_languages,
            totalTime: statistics.total_time,
            algorithm_list: statistics.unique_algorithms,
            language_list: statistics.unique_languages,
            kem_count: statistics.kem_algorithms,
            signature_count: statistics.signature_algorithms,
            classical_count: statistics.classical_algorithms,
            post_quantum_count: statistics.post_quantum_algorithms,
            avg_keygen_time: this.calculateAverage(results, 'keygen_avg'),
            avg_sign_time: this.calculateAverage(results, 'sign_avg'),
            avg_verify_time: this.calculateAverage(results, 'verify_avg'),
            avg_encrypt_time: this.calculateAverage(results, 'encrypt_avg'),
            avg_decrypt_time: this.calculateAverage(results, 'decrypt_avg'),
            statistics: statistics
        };
    }

    /**
     * ✅ CRÉE UN SUMMARY VIDE
     */
    createEmptySummary() {
        return {
            total_runs: 0,
            total_algorithms: 0,
            languages: 0,
            totalTime: 0,
            algorithm_list: [],
            language_list: [],
            kem_count: 0,
            signature_count: 0,
            classical_count: 0,
            post_quantum_count: 0,
            avg_keygen_time: 0,
            avg_sign_time: 0,
            avg_verify_time: 0,
            avg_encrypt_time: 0,
            avg_decrypt_time: 0,
            statistics: this.calculateGlobalStatistics([])
        };
    }

    /**
     * ✅ ORGANISE LES RÉSULTATS PAR LANGAGE
     */
    organizeByLanguage(allResults) {
        const byLanguage = {};

        allResults.forEach(result => {
            const language = result.language || 'Unknown';
            if (!byLanguage[language]) {
                byLanguage[language] = [];
            }
            byLanguage[language].push(result);
        });

        // Calculer les statistiques pour chaque langage
        const organized = {};
        Object.entries(byLanguage).forEach(([language, results]) => {
            if (results && results.length > 0) {
                organized[language] = {
                    total_results: results.length,
                    algorithms: [...new Set(results.map(r => r.algorithm))],
                    results: results,
                    statistics: this.calculateLanguageStats(results),
                    performance: this.calculatePerformanceStats(results)
                };
            }
        });

        return organized;
    }

    /**
     * ✅ CALCULE LES STATISTIQUES POUR UN LANGAGE
     */
    calculateLanguageStats(results) {
        if (results.length === 0) return {};

        const stats = {
            total_algorithms: [...new Set(results.map(r => r.algorithm))].length,
            avg_keygen_time: this.calculateAverage(results, 'keygen_avg'),
            avg_sign_time: this.calculateAverage(results, 'sign_avg'),
            avg_verify_time: this.calculateAverage(results, 'verify_avg'),
            avg_encrypt_time: this.calculateAverage(results, 'encrypt_avg'),
            avg_decrypt_time: this.calculateAverage(results, 'decrypt_avg'),
            kem_algorithms: results.filter(r =>
                r.subtype === 'KEM' ||
                (r.algorithm && (r.algorithm.includes('KEM') || r.algorithm.includes('ECDH') || r.algorithm.includes('Kyber')))
            ).length,
            signature_algorithms: results.filter(r =>
                r.subtype === 'Signature' ||
                (r.algorithm && (r.algorithm.includes('PSS') || r.algorithm.includes('Ed25519') ||
                    r.algorithm.includes('Dilithium') || r.algorithm.includes('Falcon') || r.algorithm.includes('SPHINCS')))
            ).length
        };

        return stats;
    }

    /**
     * ✅ CALCULE LES STATISTIQUES DE PERFORMANCE
     */
    calculatePerformanceStats(results) {
        if (results.length === 0) return {};

        // Trouver l'algorithme le plus rapide et le plus lent
        const timings = results.map(r => {
            const totalTime = (r.keygen_avg || 0) + (r.sign_avg || r.encrypt_avg || 0) + (r.verify_avg || r.decrypt_avg || 0);
            return {
                algorithm: r.algorithm,
                total_time: totalTime,
                keygen_time: r.keygen_avg || 0,
                operation_time: r.sign_avg || r.encrypt_avg || 0,
                verify_time: r.verify_avg || r.decrypt_avg || 0
            };
        }).filter(t => t.total_time > 0);

        const fastest = timings.length > 0 ? timings.reduce((min, curr) => curr.total_time < min.total_time ? curr : min) : null;
        const slowest = timings.length > 0 ? timings.reduce((max, curr) => curr.total_time > max.total_time ? curr : max) : null;

        return {
            fastest_algorithm: fastest,
            slowest_algorithm: slowest,
            average_total_time: timings.length > 0 ? timings.reduce((sum, t) => sum + t.total_time, 0) / timings.length : 0
        };
    }

    /**
     * ✅ ORGANISE LES RÉSULTATS PAR ALGORITHME
     */
    organizeByAlgorithm(allResults) {
        const byAlgorithm = {};

        allResults.forEach(result => {
            const algorithm = result.algorithm;
            if (!byAlgorithm[algorithm]) {
                byAlgorithm[algorithm] = {
                    algorithm: algorithm,
                    type: result.type || result.algorithm_type || 'Unknown',
                    subtype: result.subtype || 'Unknown',
                    results: [],
                    languages: [],
                    statistics: {}
                };
            }

            byAlgorithm[algorithm].results.push(result);

            if (result.language && !byAlgorithm[algorithm].languages.includes(result.language)) {
                byAlgorithm[algorithm].languages.push(result.language);
            }
        });

        // Calculer les statistiques pour chaque algorithme
        Object.keys(byAlgorithm).forEach(algorithm => {
            const results = byAlgorithm[algorithm].results;
            byAlgorithm[algorithm].statistics = this.calculateAlgorithmStats(results);
        });

        return byAlgorithm;
    }

    /**
     * ✅ CALCULE LES STATISTIQUES POUR UN ALGORITHME
     */
    calculateAlgorithmStats(results) {
        if (results.length === 0) return {};

        const stats = {
            total_implementations: results.length,
            languages: [...new Set(results.map(r => r.language))],
            performance_comparison: {}
        };

        // Grouper par langage pour comparaison
        const byLanguage = {};
        results.forEach(result => {
            const lang = result.language || 'Unknown';
            if (!byLanguage[lang]) {
                byLanguage[lang] = [];
            }
            byLanguage[lang].push(result);
        });

        // Calculer les moyennes par langage
        Object.entries(byLanguage).forEach(([language, langResults]) => {
            const avgResult = langResults[0];
            stats.performance_comparison[language] = {
                keygen_time: avgResult.keygen_avg || 0,
                sign_time: avgResult.sign_avg || 0,
                verify_time: avgResult.verify_avg || 0,
                encrypt_time: avgResult.encrypt_avg || 0,
                decrypt_time: avgResult.decrypt_avg || 0,
                public_key_size: avgResult.public_key_size || 0,
                private_key_size: avgResult.private_key_size || 0,
                signature_size: avgResult.signature_size || 0,
                ciphertext_size: avgResult.ciphertext_size || 0
            };
        });

        return stats;
    }

    /**
     * ✅ GÉNÈRE UNE COMPARAISON INTER-LANGAGES
     */
    generateComparison(allResults) {
        const comparison = {
            algorithm_coverage: {},
            performance_comparison: {},
            key_size_comparison: {},
            operation_comparison: {}
        };

        const byLanguage = {};
        allResults.forEach(result => {
            const language = result.language || 'Unknown';
            if (!byLanguage[language]) {
                byLanguage[language] = [];
            }
            byLanguage[language].push(result);
        });

        // Analyse de couverture des algorithmes par langage
        Object.entries(byLanguage).forEach(([language, results]) => {
            const algorithms = [...new Set(results.map(r => r.algorithm))];
            const types = [...new Set(results.map(r => r.type || r.algorithm_type).filter(Boolean))];

            comparison.algorithm_coverage[language] = {
                total_algorithms: algorithms.length,
                algorithms: algorithms,
                types_covered: types,
                coverage_percentage: (algorithms.length / [...new Set(allResults.map(r => r.algorithm))].length) * 100
            };
        });

        return comparison;
    }

    /**
     * ✅ EXTRAIT LE LANGAGE DU NOM DE FICHIER
     */
    extractLanguageFromFilename(filename) {
        const basename = path.basename(filename).toLowerCase();

        if (basename.includes('python')) return 'Python';
        if (basename.includes('go')) return 'Go';
        if (basename.includes('rust')) return 'Rust';

        return 'Unknown';
    }

    /**
     * ✅ CALCULE LA MOYENNE D'UN CHAMP
     */
    calculateAverage(results, field) {
        const values = results.map(r => parseFloat(r[field]) || 0).filter(v => v > 0);
        return values.length > 0 ? values.reduce((sum, v) => sum + v, 0) / values.length : 0;
    }

    /**
     * ✅ ANALYSE SPÉCIFIQUE KEM
     */
    async getKEMAnalysis(benchmarkId) {
        try {
            const results = await this.getBenchmarkResults(benchmarkId);
            if (!results?.data?.all_results) {
                return { kemResults: [], analysis: null };
            }

            const kemResults = results.data.all_results.filter(r =>
                r.subtype === 'KEM' ||
                (r.algorithm && (r.algorithm.includes('KEM') || r.algorithm.includes('ECDH') || r.algorithm.includes('Kyber')))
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

                // Calculer l'overhead si disponible
                if (results[0] && results[0].ciphertext_overhead_bytes) {
                    analysis[algorithm].overhead_percentage = {
                        avg: this.calculateAverage(results, 'ciphertext_overhead_bytes'),
                        relative: results[0].ciphertext_size ?
                            ((results[0].ciphertext_size / results[0].shared_secret_size_bytes) - 1) * 100 : 0
                    };
                }
            });

            return { kemResults, analysis };

        } catch (error) {
            console.error(`Error in KEM analysis:`, error);
            throw error;
        }
    }

    /**
     * ✅ EXPORTE LES RÉSULTATS AGRÉGÉS
     */
    async exportAggregatedResults(benchmarkId, aggregatedData, outputDir) {
        try {
            const exportFile = path.join(outputDir, `aggregated_results_${benchmarkId}.json`);

            const exportData = {
                benchmark_id: benchmarkId,
                timestamp: new Date().toISOString(),
                aggregated_data: aggregatedData,
                metadata: {
                    version: "2.0",
                    export_format: "webapp_aggregated_results",
                    total_results: aggregatedData.all_results ? aggregatedData.all_results.length : 0,
                    languages: aggregatedData.summary ? aggregatedData.summary.language_list : [],
                    algorithms: aggregatedData.summary ? aggregatedData.summary.algorithm_list : []
                }
            };

            await fs.writeFile(exportFile, JSON.stringify(exportData, null, 2));
            console.log(`📤 Aggregated results exported to: ${exportFile}`);

            return exportFile;
        } catch (error) {
            console.error(`❌ Error exporting aggregated results:`, error);
            throw error;
        }
    }
}

module.exports = AggregatorService;