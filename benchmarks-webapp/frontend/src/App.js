import React, { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, useNavigate } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';
import { motion } from 'framer-motion';

// Components
import Layout from './components/Layout/Layout';
import ConfigurationPage from './components/ConfigurationPage/ConfigurationPage';
import ResultsPage from './components/ResultsPage/ResultsPage';
import { LoadingScreen, ErrorBoundary } from './components/UI/UIComponents';

// Services
import { checkConnectivity } from './services/api';
import { useBenchmarkMonitoring } from './hooks/useBenchmarkMonitoring';

// Styles
import './App.css';

// MonitoringPage corrigée avec les vraies données WebSocket
const MonitoringPage = ({ benchmark, onComplete, onReset }) => {
  const {
    progress,
    logs,
    isCompleted,
    error,
    isConnected,
    connectionError
  } = useBenchmarkMonitoring(benchmark?.benchmarkId);

  // Gérer la completion automatique
  useEffect(() => {
    if (isCompleted && benchmark?.benchmarkId) {
      console.log('✅ Benchmark completed, transitioning to results...');
      setTimeout(() => {
        onComplete(benchmark.benchmarkId);
      }, 2000); // Petit délai pour voir la completion
    }
  }, [isCompleted, benchmark?.benchmarkId, onComplete]);

  // Calculer le progrès par langage basé sur les vraies données
  const getLanguageProgress = (language) => {
    if (!progress.details) return 0;

    const langData = progress.details[language.toLowerCase()];
    if (!langData) return 0;

    switch (langData.status) {
      case 'pending': return 0;
      case 'running': return langData.progress || 25;
      case 'completed': return 100;
      case 'failed': return 0;
      default: return 0;
    }
  };

  const getLanguageStatus = (language) => {
    if (!progress.details) return '⏳';

    const langData = progress.details[language.toLowerCase()];
    if (!langData) return '⏳';

    switch (langData.status) {
      case 'pending': return '⏳';
      case 'running': return '🔄';
      case 'completed': return '✅';
      case 'failed': return '❌';
      default: return '⏳';
    }
  };

  const getOverallProgress = () => {
    if (!progress.details) return 0;

    const languages = Object.values(progress.details);
    if (languages.length === 0) return 0;

    const totalProgress = languages.reduce((sum, lang) => {
      switch (lang.status) {
        case 'completed': return sum + 100;
        case 'running': return sum + (lang.progress || 25);
        case 'pending':
        case 'failed':
        default: return sum;
      }
    }, 0);

    return Math.round(totalProgress / languages.length);
  };

  if (!benchmark) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-dark-900 via-dark-800 to-blue-900/20 flex items-center justify-center">
        <div className="text-white text-center">
          <div className="text-xl">No benchmark data available</div>
          <button
            onClick={onReset}
            className="mt-4 bg-blue-600 hover:bg-blue-700 text-white px-6 py-2 rounded-lg transition-colors"
          >
            Return to Configuration
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-dark-900 via-dark-800 to-blue-900/20">
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        className="container mx-auto px-4 py-8"
      >
        <div className="max-w-4xl mx-auto">
          <motion.div
            initial={{ y: -20, opacity: 0 }}
            animate={{ y: 0, opacity: 1 }}
            className="text-center mb-8"
          >
            <h1 className="text-4xl font-bold text-white mb-2">
              🔄 Benchmark In Progress
            </h1>
            <p className="text-gray-300">
              Running cryptographic performance tests across multiple languages
            </p>
          </motion.div>

          {/* Connection status (sans l'indicateur visuel) */}
          <div className="mb-6 text-center">
            <div className={`inline-flex items-center space-x-2 px-3 py-1 rounded-lg ${isConnected ? 'text-green-400' : 'text-red-400'
              }`}>
              <div className={`w-2 h-2 rounded-full ${isConnected ? 'bg-green-400' : 'bg-red-400'
                }`} />
              <span className="text-sm text-gray-300">
                {isConnected ? 'Connected to backend' : 'Disconnected'}
              </span>
              {connectionError && (
                <span className="text-xs text-red-400">({connectionError})</span>
              )}
            </div>
          </div>

          {/* Error display */}
          {error && (
            <div className="mb-4 p-3 bg-red-900/50 border border-red-500 rounded-lg">
              <p className="text-red-400 text-sm">⚠ Error: {error}</p>
            </div>
          )}

          {/* Overall Progress Bar */}
          <div className="mb-6">
            <div className="flex justify-between items-center mb-2">
              <span className="text-sm font-medium text-gray-300">Overall Progress</span>
              <span className="text-sm text-gray-400">{getOverallProgress()}%</span>
            </div>
            <div className="w-full bg-dark-700 rounded-full h-3 overflow-hidden">
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${getOverallProgress()}%` }}
                transition={{ duration: 0.5 }}
                className="h-full bg-gradient-to-r from-blue-500 to-purple-500"
              />
            </div>
            <div className="text-xs text-gray-500 mt-1">
              Status: {progress.status || 'initializing'}
            </div>
          </div>

          {/* Language progress basé sur les données backend */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
            {['Python', 'Go', 'Rust'].map((lang) => {
              const langProgress = getLanguageProgress(lang);
              const status = getLanguageStatus(lang);

              return (
                <div key={lang} className="bg-dark-800 rounded-lg p-4">
                  <div className="flex items-center justify-between mb-2">
                    <h3 className="text-sm font-medium text-white">{lang}</h3>
                    <span className="text-lg">{status}</span>
                  </div>
                  <div className="w-full bg-dark-700 rounded-full h-2 mb-2">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${langProgress}%` }}
                      transition={{ duration: 0.5 }}
                      className={`h-full rounded-full ${lang === 'Python' ? 'bg-blue-500' :
                          lang === 'Go' ? 'bg-cyan-500' : 'bg-orange-500'
                        }`}
                    />
                  </div>
                  <div className="text-xs text-gray-400">
                    {langProgress}% - {progress.details?.[lang.toLowerCase()]?.status || 'pending'}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Real-time logs */}
          <div className="bg-dark-900 rounded-lg p-4 h-64 overflow-y-auto font-mono text-sm">
            <div className="flex justify-between items-center mb-2">
              <span className="text-gray-400">Live Logs</span>
              <span className="text-xs text-gray-500">{logs.length} entries</span>
            </div>

            {logs.length === 0 ? (
              <div className="text-gray-500">Waiting for logs...</div>
            ) : (
              logs.slice(-50).map((log, index) => (
                <div key={log.id || index} className="mb-1 text-xs">
                  <span className="text-gray-500">
                    {new Date(log.timestamp).toLocaleTimeString()}
                  </span>
                  {log.language && (
                    <span className={`ml-2 text-xs font-bold ${log.language === 'python' ? 'text-blue-400' :
                        log.language === 'go' ? 'text-cyan-400' :
                          log.language === 'rust' ? 'text-orange-400' :
                            'text-gray-300'
                      }`}>
                      [{log.language.toUpperCase()}]
                    </span>
                  )}
                  <span className="text-gray-300 ml-1">{log.message}</span>
                </div>
              ))
            )}
          </div>

          {/* Completion indicator */}
          {isCompleted && (
            <motion.div
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              className="mt-4 p-4 bg-green-900/30 border border-green-500/50 rounded-lg text-center"
            >
              <div className="text-green-400 text-3xl mb-2">✅</div>
              <p className="text-green-400 font-medium">Benchmark Completed!</p>
              <p className="text-green-300 text-sm">Redirecting to results...</p>
            </motion.div>
          )}

          <div className="flex justify-center mt-6">
            <button
              onClick={onReset}
              className="bg-gray-600 hover:bg-gray-700 text-white px-4 py-2 rounded-lg transition-colors"
            >
              Cancel & Return
            </button>
          </div>
        </div>
      </motion.div>
    </div>
  );
};

// Main App Component - DOIT ÊTRE À L'INTÉRIEUR DU ROUTER
function AppContent() {
  const navigate = useNavigate();
  const [currentBenchmark, setCurrentBenchmark] = useState(null);
  const [backendConnected, setBackendConnected] = useState(false);
  const [connectionError, setConnectionError] = useState(null);
  const [isCheckingConnection, setIsCheckingConnection] = useState(true);

  // Vérifier la connectivité backend (en arrière-plan, sans affichage)
  const checkBackend = async () => {
    try {
      const result = await checkConnectivity();
      setBackendConnected(result.connected);
      setConnectionError(result.connected ? null : result.error?.message);
    } catch (error) {
      setBackendConnected(false);
      setConnectionError(error.message);
    } finally {
      setIsCheckingConnection(false);
    }
  };

  // Vérification initiale et périodique
  useEffect(() => {
    checkBackend();

    const interval = setInterval(() => {
      // Vérifications périodiques sans loading
      checkConnectivity().then(result => {
        setBackendConnected(result.connected);
        setConnectionError(result.connected ? null : result.error?.message);
      });
    }, 30000); // Vérifier toutes les 30s

    return () => clearInterval(interval);
  }, []);

  // Affichage du loading initial
  if (isCheckingConnection) {
    return <LoadingScreen message="Checking backend connection..." />;
  }

  // Gestionnaires d'événements
  const handleBenchmarkStart = (benchmarkData) => {
    console.log('🚀 Starting benchmark:', benchmarkData);
    setCurrentBenchmark(benchmarkData);
    navigate(`/monitor/${benchmarkData.benchmarkId}`);
  };

  const handleBenchmarkComplete = (benchmarkId) => {
    console.log('✅ Benchmark completed:', benchmarkId);
    navigate(`/results/${benchmarkId}`);
  };

  const handleReset = () => {
    console.log('🔄 Resetting to configuration');
    setCurrentBenchmark(null);
    navigate('/');
  };

  // Affichage d'erreur de connexion critique (sans l'indicateur permanent)
  if (!backendConnected && connectionError) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-dark-900 via-dark-800 to-red-900/20 flex items-center justify-center">
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          className="glass-dark p-8 max-w-md text-center"
        >
          <div className="text-red-400 text-6xl mb-4">⚠️</div>
          <h1 className="text-2xl font-bold text-white mb-4">
            Backend Connection Failed
          </h1>
          <p className="text-gray-300 mb-6">
            Unable to connect to the benchmark server. Please ensure the backend is running.
          </p>
          <button
            onClick={() => {
              setIsCheckingConnection(true);
              checkBackend();
            }}
            className="bg-blue-600 hover:bg-blue-700 text-white px-6 py-2 rounded-lg transition-colors"
          >
            Retry Connection
          </button>
        </motion.div>
      </div>
    );
  }

  return (
    <ErrorBoundary>
      <div className="App">
        <Routes>
          {/* Configuration page */}
          <Route
            path="/"
            element={
              <Layout>
                <ConfigurationPage onBenchmarkStart={handleBenchmarkStart} />
              </Layout>
            }
          />

          {/* Monitoring page */}
          <Route
            path="/monitor/:benchmarkId"
            element={
              <MonitoringPage
                benchmark={currentBenchmark}
                onComplete={handleBenchmarkComplete}
                onReset={handleReset}
              />
            }
          />

          {/* Results page */}
          <Route
            path="/results/:benchmarkId"
            element={
              <ResultsPage onReset={handleReset} />
            }
          />

          {/* Redirect any unknown routes to home */}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>

        <Toaster
          position="top-right"
          toastOptions={{
            duration: 4000,
            style: {
              background: '#1f2937',
              color: '#f3f4f6',
              border: '1px solid #374151'
            }
          }}
        />
      </div>
    </ErrorBoundary>
  );
}

// Wrapper principal avec Router
function App() {
  return (
    <Router>
      <AppContent />
    </Router>
  );
}

export default App;