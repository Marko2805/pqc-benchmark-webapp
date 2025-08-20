const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs-extra');
const { v4: uuidv4 } = require('uuid');
const websocketService = require('./websocketService');
const aggregatorService = require('./aggregatorService'); // ← ADD THIS IMPORT

class RunnerService {
    constructor() {
        this.activeBenchmarks = new Map();
        this.scriptsPath = path.resolve(__dirname, '../../scripts');
        // Dossier de résultats centralisé au niveau racine du projet
        this.centralResultsPath = path.resolve(__dirname, '../../temp_results');
        this.initializeService();
    }

    /**
     * Initialise le service et vérifie les runners
     */
    async initializeService() {
        console.log(`📁 Scripts path: ${this.scriptsPath}`);
        console.log(`📊 Central results path: ${this.centralResultsPath}`);

        // Créer le dossier de résultats centralisé
        try {
            await fs.ensureDir(this.centralResultsPath);
            console.log(`✅ Central results directory ready: ${this.centralResultsPath}`);
        } catch (error) {
            console.error(`❌ Failed to create central results directory: ${error.message}`);
        }

        // Vérifier l'existence des scripts
        const runners = {
            python: path.join(this.scriptsPath, 'python', 'webapp_runner.py'),
            go: path.join(this.scriptsPath, 'go', 'webapp_runner.go'),
            rust: path.join(this.scriptsPath, 'rust')
        };

        for (const [lang, scriptPath] of Object.entries(runners)) {
            const exists = await fs.pathExists(scriptPath);
            console.log(`${lang.toUpperCase()} runner: ${exists ? '✅' : '❌'} ${scriptPath}`);
        }

        // Vérifier les exécutables
        await this.checkExecutables();
    }

    /**
     * Vérifie la disponibilité des exécutables
     */
    async checkExecutables() {
        const executables = [
            { name: 'python', args: ['--version'] },
            { name: 'go', args: ['version'] },
            { name: 'cargo', args: ['--version'] }
        ];

        for (const { name, args } of executables) {
            await new Promise((resolve) => {
                console.log(`Checking ${name}...`);
                const process = spawn(name, args, { stdio: 'pipe' });

                let output = '';
                let error = '';

                process.stdout.on('data', (data) => {
                    output += data.toString();
                });

                process.stderr.on('data', (data) => {
                    error += data.toString();
                });

                process.on('close', (code) => {
                    console.log(`${name.toUpperCase()}: Code ${code}, Output: ${output.trim()}, Error: ${error.trim()}`);
                    console.log(`${name.toUpperCase()}: ${code === 0 ? '✅' : '❌'} Available`);
                    resolve();
                });

                process.on('error', (error) => {
                    console.log(`${name.toUpperCase()}: ❌ Spawn error: ${error.message}`);
                    resolve();
                });
            });
        }
    }

    /**
     * Lance un benchmark avec les 3 runners (Python, Go, Rust)
     */
    async startBenchmark(config) {
        const benchmarkId = uuidv4();
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const outputDir = path.join(this.centralResultsPath, `benchmark_${benchmarkId}_${timestamp}`);

        // Créer le benchmark dans la map
        const benchmark = {
            id: benchmarkId,
            status: 'initializing',
            progress: {
                overall: 0,
                current: null,
                details: {
                    python: { status: 'pending', progress: 0, startTime: null, endTime: null },
                    go: { status: 'pending', progress: 0, startTime: null, endTime: null },
                    rust: { status: 'pending', progress: 0, startTime: null, endTime: null }
                }
            },
            config,
            outputDir,
            startTime: new Date(),
            endTime: null,
            logs: [],
            results: {},
            error: null
        };

        this.activeBenchmarks.set(benchmarkId, benchmark);
        console.log(`🚀 Starting benchmark ${benchmarkId} with config:`, config);

        // Créer le dossier de sortie
        try {
            await fs.ensureDir(outputDir);
            this.addLog(benchmarkId, `Created output directory: ${outputDir}`);
        } catch (error) {
            console.error(`❌ Failed to create output directory: ${error.message}`);
            benchmark.status = 'failed';
            benchmark.error = `Failed to create output directory: ${error.message}`;
            this.broadcastProgress(benchmarkId);
            return { success: false, error: error.message, benchmarkId };
        }

        // Diffuser le statut initial
        benchmark.status = 'running';
        this.addLog(benchmarkId, 'Benchmark started - initializing runners...');
        this.broadcastProgress(benchmarkId);

        // Lancer l'exécution asynchrone
        this.runBenchmarkAsync(benchmarkId);

        return {
            success: true,
            benchmarkId,
            message: 'Benchmark started successfully',
            outputDir
        };
    }

    /**
     * Exécute le benchmark de manière asynchrone
     */
    async runBenchmarkAsync(benchmarkId) {
        const benchmark = this.activeBenchmarks.get(benchmarkId);
        if (!benchmark) {
            console.error(`❌ Benchmark ${benchmarkId} not found`);
            return;
        }

        try {
            const languages = benchmark.config.languages || ['python', 'go', 'rust'];
            console.log(`🔄 Running benchmark for languages: ${languages.join(', ')}`);
            this.addLog(benchmarkId, `Running benchmark for: ${languages.join(', ')}`);

            // Exécuter chaque langage séquentiellement avec vraie progression
            for (let i = 0; i < languages.length; i++) {
                const language = languages[i];

                // Mettre à jour le statut
                benchmark.progress.current = language;
                benchmark.progress.details[language].status = 'running';
                benchmark.progress.details[language].startTime = new Date();

                this.addLog(benchmarkId, `🚀 Starting ${language.toUpperCase()} runner...`);
                this.broadcastProgress(benchmarkId);

                try {
                    // Exécuter le runner spécifique
                    const result = await this.runLanguageBenchmark(benchmarkId, language);

                    if (result.success) {
                        benchmark.progress.details[language].status = 'completed';
                        benchmark.progress.details[language].endTime = new Date();
                        benchmark.results[language] = result.data;
                        this.addLog(benchmarkId, `✅ ${language.toUpperCase()} runner completed successfully`);
                    } else {
                        benchmark.progress.details[language].status = 'failed';
                        benchmark.progress.details[language].error = result.error;
                        this.addLog(benchmarkId, `❌ ${language.toUpperCase()} runner failed: ${result.error}`, 'error');
                    }

                } catch (error) {
                    console.error(`❌ Error running ${language} benchmark:`, error);
                    benchmark.progress.details[language].status = 'failed';
                    benchmark.progress.details[language].error = error.message;
                    this.addLog(benchmarkId, `❌ ${language.toUpperCase()} runner error: ${error.message}`, 'error');
                }

                // Calculer le progrès global
                const completedLanguages = Object.values(benchmark.progress.details)
                    .filter(detail => detail.status === 'completed').length;
                benchmark.progress.overall = Math.round((completedLanguages / languages.length) * 100);

                this.broadcastProgress(benchmarkId);
            }

            // ========================================
            // 🔥 FIX: ADD MISSING AGGREGATION STEP
            // ========================================

            this.addLog(benchmarkId, '📊 Aggregating results from all runners...');
            try {
                // Aggregate all results into a consolidated format
                const aggregatedResults = await aggregatorService.aggregateResults(benchmarkId, benchmark.outputDir);

                // Store aggregated results in the benchmark object
                benchmark.aggregatedResults = aggregatedResults;

                this.addLog(benchmarkId, `✅ Results aggregated successfully: ${aggregatedResults.data?.summary?.total_runs || 0} total results`);

                // Export aggregated results to JSON file
                await aggregatorService.exportAggregatedResults(benchmarkId, aggregatedResults.data, benchmark.outputDir);
                this.addLog(benchmarkId, '📤 Aggregated results exported to JSON');

            } catch (aggregationError) {
                console.error(`❌ Error during aggregation for ${benchmarkId}:`, aggregationError);
                this.addLog(benchmarkId, `❌ Aggregation failed: ${aggregationError.message}`, 'error');
                // Don't fail the entire benchmark, just mark aggregation as failed
                benchmark.aggregationError = aggregationError.message;
            }

            // Finaliser le benchmark
            benchmark.status = 'completed';
            benchmark.endTime = new Date();
            benchmark.progress.overall = 100;
            benchmark.progress.current = null;

            this.addLog(benchmarkId, '🎉 All runners completed successfully!');
            this.broadcastProgress(benchmarkId);

            // Diffuser la completion
            websocketService.broadcastCompletion(benchmarkId, {
                status: 'completed',
                results: benchmark.results,
                aggregatedResults: benchmark.aggregatedResults, // ← Include aggregated results
                summary: this.generateSummary(benchmark.results)
            });

            console.log(`✅ Benchmark ${benchmarkId} completed successfully`);

        } catch (error) {
            console.error(`❌ Benchmark ${benchmarkId} failed:`, error);
            benchmark.status = 'failed';
            benchmark.error = error.message;
            benchmark.endTime = new Date();

            this.addLog(benchmarkId, `❌ Benchmark failed: ${error.message}`, 'error');
            this.broadcastProgress(benchmarkId);

            websocketService.broadcastError(benchmarkId, {
                error: error.message,
                status: 'failed'
            });
        }
    }

    /**
     * Exécute un runner spécifique par langage
     */
    async runLanguageBenchmark(benchmarkId, language) {
        switch (language.toLowerCase()) {
            case 'python':
                return await this.runPythonBenchmark(benchmarkId);
            case 'go':
                return await this.runGoBenchmark(benchmarkId);
            case 'rust':
                return await this.runRustBenchmark(benchmarkId);
            default:
                throw new Error(`Unsupported language: ${language}`);
        }
    }

    /**
     * Exécute le runner Python avec progrès en temps réel
     */
    async runPythonBenchmark(benchmarkId) {
        const benchmark = this.activeBenchmarks.get(benchmarkId);
        const pythonScript = path.join(this.scriptsPath, 'python', 'webapp_runner.py');

        if (!await fs.pathExists(pythonScript)) {
            throw new Error(`Python script not found: ${pythonScript}`);
        }

        const args = this.buildArgs(benchmark.config, benchmark.outputDir, 'python');

        console.log(`🐍 Python command: python "${pythonScript}" ${args.join(' ')}`);
        this.addLog(benchmarkId, `Starting Python benchmark with ${args.length} arguments`, 'python');

        return new Promise((resolve, reject) => {
            const process = spawn('python', [pythonScript, ...args], {
                stdio: ['ignore', 'pipe', 'pipe']
            });

            let outputBuffer = '';
            let errorBuffer = '';
            let progressRegex = /Progress:\s*(\d+)%/i;

            process.stdout.on('data', (data) => {
                const output = data.toString();
                outputBuffer += output;

                // Extraire et diffuser le progrès
                const progressMatch = output.match(progressRegex);
                if (progressMatch) {
                    const progress = parseInt(progressMatch[1]);
                    benchmark.progress.details.python.progress = progress;
                    this.broadcastProgress(benchmarkId);
                }

                // Log chaque ligne de sortie
                output.split('\n').filter(line => line.trim()).forEach(line => {
                    this.addLog(benchmarkId, line.trim(), 'python');
                });

                console.log(`Python stdout: ${output.trim()}`);
            });

            process.stderr.on('data', (data) => {
                const error = data.toString();
                errorBuffer += error;
                this.addLog(benchmarkId, `stderr: ${error.trim()}`, 'python');
                console.error(`Python stderr: ${error.trim()}`);
            });

            process.on('close', async (code) => {
                console.log(`🐍 Python process exited with code: ${code}`);

                if (code === 0) {
                    this.addLog(benchmarkId, 'Python benchmark completed successfully', 'python');

                    try {
                        const resultData = await this.readResultFiles(benchmark.outputDir, 'python');
                        resolve({
                            success: true,
                            data: resultData,
                            output: outputBuffer
                        });
                    } catch (readError) {
                        console.error('Error reading Python results:', readError);
                        resolve({
                            success: true,
                            data: { message: 'Completed but could not read results' },
                            output: outputBuffer
                        });
                    }
                } else {
                    const errorMsg = `Python exited with code ${code}. Error: ${errorBuffer}`;
                    this.addLog(benchmarkId, errorMsg, 'python');
                    resolve({
                        success: false,
                        error: errorMsg,
                        output: outputBuffer
                    });
                }
            });

            process.on('error', (error) => {
                console.error(`🐍 Python process error:`, error);
                const errorMsg = `Failed to start Python process: ${error.message}`;
                this.addLog(benchmarkId, errorMsg, 'python');
                reject(new Error(errorMsg));
            });

            // Timeout de sécurité
            setTimeout(() => {
                if (!process.killed) {
                    console.log('🐍 Python process timeout, killing...');
                    process.kill('SIGTERM');
                    reject(new Error('Python process timeout'));
                }
            }, 300000); // 5 minutes
        });
    }

    /**
     * Exécute le runner Go avec progrès en temps réel
     */
    async runGoBenchmark(benchmarkId) {
        const benchmark = this.activeBenchmarks.get(benchmarkId);
        const goScript = path.join(this.scriptsPath, 'go', 'webapp_runner.go');

        if (!await fs.pathExists(goScript)) {
            throw new Error(`Go script not found: ${goScript}`);
        }

        const args = this.buildArgs(benchmark.config, benchmark.outputDir, 'go');

        console.log(`🔷 Go command: go run "${goScript}" ${args.join(' ')}`);
        this.addLog(benchmarkId, `Starting Go benchmark with ${args.length} arguments`, 'go');

        return new Promise((resolve, reject) => {
            const process = spawn('go', ['run', goScript, ...args], {
                cwd: path.dirname(goScript),
                stdio: ['ignore', 'pipe', 'pipe']
            });

            let outputBuffer = '';
            let errorBuffer = '';
            let progressRegex = /Progress:\s*(\d+)%/i;

            process.stdout.on('data', (data) => {
                const output = data.toString();
                outputBuffer += output;

                // Extraire et diffuser le progrès
                const progressMatch = output.match(progressRegex);
                if (progressMatch) {
                    const progress = parseInt(progressMatch[1]);
                    benchmark.progress.details.go.progress = progress;
                    this.broadcastProgress(benchmarkId);
                }

                // Log chaque ligne de sortie
                output.split('\n').filter(line => line.trim()).forEach(line => {
                    this.addLog(benchmarkId, line.trim(), 'go');
                });

                console.log(`Go stdout: ${output.trim()}`);
            });

            process.stderr.on('data', (data) => {
                const error = data.toString();
                errorBuffer += error;
                this.addLog(benchmarkId, `stderr: ${error.trim()}`, 'go');
                console.error(`Go stderr: ${error.trim()}`);
            });

            process.on('close', async (code) => {
                console.log(`🔷 Go process exited with code: ${code}`);

                if (code === 0) {
                    this.addLog(benchmarkId, 'Go benchmark completed successfully', 'go');

                    try {
                        const resultData = await this.readResultFiles(benchmark.outputDir, 'go');
                        resolve({
                            success: true,
                            data: resultData,
                            output: outputBuffer
                        });
                    } catch (readError) {
                        console.error('Error reading Go results:', readError);
                        resolve({
                            success: true,
                            data: { message: 'Completed but could not read results' },
                            output: outputBuffer
                        });
                    }
                } else {
                    const errorMsg = `Go exited with code ${code}. Error: ${errorBuffer}`;
                    this.addLog(benchmarkId, errorMsg, 'go');
                    resolve({
                        success: false,
                        error: errorMsg,
                        output: outputBuffer
                    });
                }
            });

            process.on('error', (error) => {
                console.error(`🔷 Go process error:`, error);
                const errorMsg = `Failed to start Go process: ${error.message}`;
                this.addLog(benchmarkId, errorMsg, 'go');
                reject(new Error(errorMsg));
            });

            // Timeout de sécurité
            setTimeout(() => {
                if (!process.killed) {
                    console.log('🔷 Go process timeout, killing...');
                    process.kill('SIGTERM');
                    reject(new Error('Go process timeout'));
                }
            }, 300000); // 5 minutes
        });
    }

    /**
     * Exécute le runner Rust avec progrès en temps réel
     */
    async runRustBenchmark(benchmarkId) {
        const benchmark = this.activeBenchmarks.get(benchmarkId);
        const rustDir = path.join(this.scriptsPath, 'rust');

        if (!await fs.pathExists(rustDir)) {
            throw new Error(`Rust directory not found: ${rustDir}`);
        }

        const args = this.buildArgs(benchmark.config, benchmark.outputDir, 'rust');

        console.log(`🦀 Rust command: cargo run --release -- ${args.join(' ')}`);
        this.addLog(benchmarkId, `Starting Rust benchmark with ${args.length} arguments`, 'rust');

        return new Promise((resolve, reject) => {
            const process = spawn('cargo', ['run', '--release', '--', ...args], {
                cwd: rustDir,
                stdio: ['ignore', 'pipe', 'pipe']
            });

            let outputBuffer = '';
            let errorBuffer = '';
            let progressRegex = /Progress:\s*(\d+)%/i;

            process.stdout.on('data', (data) => {
                const output = data.toString();
                outputBuffer += output;

                // Extraire et diffuser le progrès
                const progressMatch = output.match(progressRegex);
                if (progressMatch) {
                    const progress = parseInt(progressMatch[1]);
                    benchmark.progress.details.rust.progress = progress;
                    this.broadcastProgress(benchmarkId);
                }

                // Log chaque ligne de sortie
                output.split('\n').filter(line => line.trim()).forEach(line => {
                    this.addLog(benchmarkId, line.trim(), 'rust');
                });

                console.log(`Rust stdout: ${output.trim()}`);
            });

            process.stderr.on('data', (data) => {
                const error = data.toString();
                errorBuffer += error;

                // Rust affiche souvent des infos de compilation sur stderr
                if (!error.includes('Compiling') && !error.includes('Finished')) {
                    this.addLog(benchmarkId, `stderr: ${error.trim()}`, 'rust');
                }
                console.error(`Rust stderr: ${error.trim()}`);
            });

            process.on('close', async (code) => {
                console.log(`🦀 Rust process exited with code: ${code}`);

                if (code === 0) {
                    this.addLog(benchmarkId, 'Rust benchmark completed successfully', 'rust');

                    try {
                        const resultData = await this.readResultFiles(benchmark.outputDir, 'rust');
                        resolve({
                            success: true,
                            data: resultData,
                            output: outputBuffer
                        });
                    } catch (readError) {
                        console.error('Error reading Rust results:', readError);
                        resolve({
                            success: true,
                            data: { message: 'Completed but could not read results' },
                            output: outputBuffer
                        });
                    }
                } else {
                    const errorMsg = `Rust exited with code ${code}. Error: ${errorBuffer}`;
                    this.addLog(benchmarkId, errorMsg, 'rust');
                    resolve({
                        success: false,
                        error: errorMsg,
                        output: outputBuffer
                    });
                }
            });

            process.on('error', (error) => {
                console.error(`🦀 Rust process error:`, error);
                const errorMsg = `Failed to start Rust process: ${error.message}`;
                this.addLog(benchmarkId, errorMsg, 'rust');
                reject(new Error(errorMsg));
            });

            // Timeout de sécurité plus long pour Rust (compilation)
            setTimeout(() => {
                if (!process.killed) {
                    console.log('🦀 Rust process timeout, killing...');
                    process.kill('SIGTERM');
                    reject(new Error('Rust process timeout'));
                }
            }, 600000); // 10 minutes pour Rust
        });
    }

    /**
     * Construit les arguments pour les runners - CORRIGÉ
     */
    buildArgs(config, outputDir, language) {
        const args = [];

        // CORRECTION: Tous les langages utilisent maintenant --output-dir
        args.push('--output-dir', outputDir);

        args.push('--runs', config.runs?.toString() || '1');
        args.push('--input-size', config.inputSize?.toString() || '1024');

        // Ajouter les algorithmes - gérer string ET array
        if (config.algorithms) {
            let algorithmsString;
            if (Array.isArray(config.algorithms)) {
                algorithmsString = config.algorithms.join(',');
            } else {
                algorithmsString = config.algorithms.toString();
            }
            args.push('--algorithms', algorithmsString);
        }

        // Arguments spécifiques au type de données
        if (config.dataType) {
            args.push('--data-type', config.dataType);
        }

        // Arguments pour les données d'entrée
        if (config.inputText) {
            args.push('--input-text', config.inputText);
        } else if (config.inputFile) {
            args.push('--input-file', config.inputFile);
        }

        // Arguments spécifiques par langage
        switch (language) {
            case 'python':
                args.push('--prefix', 'python_results');
                break;
            case 'go':
                args.push('--prefix', 'go_results');
                break;
            case 'rust':
                args.push('--prefix', 'rust_results');
                break;
        }

        console.log(`🔧 Args for ${language}:`, args);
        return args;
    }

    /**
     * Lit les fichiers de résultats - FIXED for Windows
     */
    async readResultFiles(outputDir, language) {
        try {
            console.log(`📋 Looking for ${language} files in: ${outputDir}`);

            // Pattern de recherche selon le langage
            const patterns = {
                python: 'python_results_*.csv',
                go: 'go_results_*.csv',
                rust: 'rust_results_*.csv'
            };

            const pattern = patterns[language];
            if (!pattern) {
                throw new Error(`Unknown language: ${language}`);
            }

            // Lister tous les fichiers du répertoire
            const allFiles = await fs.readdir(outputDir);
            console.log(`📋 All files in ${outputDir}:`, allFiles);

            // FIXED: Use simple file filtering instead of glob on Windows
            const prefix = pattern.replace('*.csv', '').replace('*', '');
            const matchingFiles = allFiles.filter(file => {
                return file.startsWith(prefix) && file.endsWith('.csv');
            });

            console.log(`📋 Found ${matchingFiles.length} result files for ${language}:`, matchingFiles);

            if (matchingFiles.length === 0) {
                // Fallback: chercher aussi dans le répertoire racine temp_results
                try {
                    const fallbackFiles = await fs.readdir(this.centralResultsPath);
                    const fallbackMatches = fallbackFiles.filter(file => {
                        return file.startsWith(prefix) && file.endsWith('.csv');
                    });

                    if (fallbackMatches.length > 0) {
                        console.log(`📋 Found ${fallbackMatches.length} fallback files:`, fallbackMatches);
                        const fallbackPath = path.join(this.centralResultsPath, fallbackMatches[0]);
                        return await this.parseCsvFile(fallbackPath);
                    }
                } catch (fallbackError) {
                    console.log(`No fallback directory or files found: ${fallbackError.message}`);
                }

                throw new Error(`No result files found for ${language} in ${outputDir}`);
            }

            // Prendre le fichier le plus récent
            const filesWithStats = await Promise.all(
                matchingFiles.map(async (file) => {
                    const filePath = path.join(outputDir, file);
                    const stats = await fs.stat(filePath);
                    return { file, path: filePath, mtime: stats.mtime };
                })
            );

            const latestFile = filesWithStats.sort((a, b) => b.mtime - a.mtime)[0];

            console.log(`📋 Using latest file: ${latestFile.file}`);
            return await this.parseCsvFile(latestFile.path);

        } catch (error) {
            console.error(`❌ Error reading ${language} result files:`, error);
            throw error;
        }
    }

    /**
     * Parse un fichier CSV de résultats
     */
    async parseCsvFile(filePath) {
        try {
            const csvContent = await fs.readFile(filePath, 'utf-8');
            const csv = require('csv-parser');
            const results = [];

            return new Promise((resolve, reject) => {
                const stream = require('stream');
                const readableStream = stream.Readable.from([csvContent]);

                readableStream
                    .pipe(csv())
                    .on('data', (row) => {
                        results.push(row);
                    })
                    .on('end', () => {
                        console.log(`📊 Parsed ${results.length} results from ${path.basename(filePath)}`);
                        resolve(results);
                    })
                    .on('error', (error) => {
                        reject(error);
                    });
            });
        } catch (error) {
            console.error(`❌ Error parsing CSV file ${filePath}:`, error);
            throw error;
        }
    }

    /**
     * Génère un résumé des résultats
     */
    generateSummary(results) {
        const summary = {
            totalAlgorithms: 0,
            totalTime: 0,
            languages: Object.keys(results),
            fastest: null,
            slowest: null
        };

        for (const [language, data] of Object.entries(results)) {
            if (Array.isArray(data)) {
                summary.totalAlgorithms += data.length;

                data.forEach(result => {
                    // Calculer le temps total pour cet algorithme
                    const totalTime = (parseFloat(result.keygen_avg) || 0) +
                        (parseFloat(result.sign_avg) || 0) +
                        (parseFloat(result.verify_avg) || 0) +
                        (parseFloat(result.encrypt_avg) || 0) +
                        (parseFloat(result.decrypt_avg) || 0);

                    summary.totalTime += totalTime;

                    // Trouver le plus rapide et le plus lent
                    if (!summary.fastest || totalTime < summary.fastest.time) {
                        summary.fastest = {
                            algorithm: result.algorithm,
                            language: language,
                            time: totalTime
                        };
                    }

                    if (!summary.slowest || totalTime > summary.slowest.time) {
                        summary.slowest = {
                            algorithm: result.algorithm,
                            language: language,
                            time: totalTime
                        };
                    }
                });
            }
        }

        return summary;
    }

    /**
     * Ajoute un log au benchmark
     */
    addLog(benchmarkId, message, source = 'system') {
        const benchmark = this.activeBenchmarks.get(benchmarkId);
        if (!benchmark) return;

        const logEntry = {
            timestamp: new Date().toISOString(),
            source,
            message
        };

        benchmark.logs.push(logEntry);

        // Diffuser le log via WebSocket
        websocketService.broadcastLog(benchmarkId, logEntry);
    }

    /**
     * Diffuse le progrès via WebSocket
     */
    broadcastProgress(benchmarkId) {
        const benchmark = this.activeBenchmarks.get(benchmarkId);
        if (!benchmark) return;

        const progressData = {
            status: benchmark.status,
            progress: benchmark.progress,
            current: benchmark.progress.current
        };

        websocketService.broadcastProgress(benchmarkId, progressData);
        console.log(`📊 Progress broadcasted for ${benchmarkId}: ${benchmark.progress.overall}%`);
    }

    /**
     * Obtient le statut d'un benchmark
     */
    getBenchmarkStatus(benchmarkId) {
        const benchmark = this.activeBenchmarks.get(benchmarkId);
        if (!benchmark) {
            return null;
        }

        return {
            id: benchmark.id,
            status: benchmark.status,
            progress: benchmark.progress,
            config: benchmark.config,
            startTime: benchmark.startTime,
            endTime: benchmark.endTime,
            results: benchmark.results,
            error: benchmark.error,
            logs: benchmark.logs.slice(-50) // Derniers 50 logs
        };
    }

    /**
     * Annule un benchmark
     */
    async cancelBenchmark(benchmarkId) {
        const benchmark = this.activeBenchmarks.get(benchmarkId);
        if (!benchmark) {
            throw new Error(`Benchmark ${benchmarkId} not found`);
        }

        benchmark.status = 'cancelled';
        benchmark.endTime = new Date();

        this.addLog(benchmarkId, 'Benchmark cancelled by user');
        this.broadcastProgress(benchmarkId);

        return { success: true, message: 'Benchmark cancelled' };
    }

    /**
     * Nettoie les benchmarks anciens
     */
    async cleanupOldBenchmarks() {
        const now = Date.now();
        const maxAge = 24 * 60 * 60 * 1000; // 24 heures

        for (const [benchmarkId, benchmark] of this.activeBenchmarks.entries()) {
            const age = now - benchmark.startTime.getTime();
            if (age > maxAge && (benchmark.status === 'completed' || benchmark.status === 'failed')) {
                this.activeBenchmarks.delete(benchmarkId);
                console.log(`🗑️ Cleaned up old benchmark: ${benchmarkId}`);
            }
        }
    }
}

module.exports = new RunnerService();