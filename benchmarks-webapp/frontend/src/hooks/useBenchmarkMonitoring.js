import { useState, useEffect, useCallback } from 'react';
import { useWebSocket } from './useWebSocket';

/**
 * Hook spécialisé pour le monitoring en temps réel d'un benchmark
 * Connecte aux vraies données WebSocket du backend
 */
export const useBenchmarkMonitoring = (benchmarkId) => {
    const [progress, setProgress] = useState({
        status: 'initializing',
        current: null,
        details: {
            python: { status: 'pending', progress: 0 },
            go: { status: 'pending', progress: 0 },
            rust: { status: 'pending', progress: 0 }
        }
    });

    const [logs, setLogs] = useState([]);
    const [isCompleted, setIsCompleted] = useState(false);
    const [error, setError] = useState(null);

    const ws = useWebSocket();

    // Écouter les mises à jour de progrès
    useEffect(() => {
        if (!benchmarkId || !ws.isConnected) return;

        console.log(`🔌 Subscribing to benchmark progress: ${benchmarkId}`);

        const unsubscribeProgress = ws.on('benchmark-progress', (data) => {
            if (data.benchmarkId === benchmarkId) {
                console.log('📊 Benchmark progress update:', data);

                setProgress(prevProgress => ({
                    ...prevProgress,
                    status: data.status || prevProgress.status,
                    current: data.current || prevProgress.current,
                    details: {
                        ...prevProgress.details,
                        ...(data.details || {})
                    }
                }));

                // Ajouter les nouveaux logs s'ils existent
                if (data.logs && data.logs.length > 0) {
                    setLogs(prevLogs => {
                        const newLogs = data.logs.map(log => ({
                            id: `${Date.now()}-${Math.random()}`,
                            message: log.message || log,
                            timestamp: log.timestamp || new Date().toISOString(),
                            language: log.language || null
                        }));

                        // Éviter les doublons et limiter à 100 logs
                        const allLogs = [...prevLogs, ...newLogs];
                        return allLogs.slice(-100);
                    });
                }

                // Vérifier si c'est terminé
                if (data.status === 'completed') {
                    console.log('✅ Benchmark completed via progress update');
                    setIsCompleted(true);
                }
            }
        });

        return unsubscribeProgress;
    }, [ws, benchmarkId]);

    // Écouter les logs individuels
    useEffect(() => {
        if (!benchmarkId || !ws.isConnected) return;

        const unsubscribeLogs = ws.on('benchmark_log', (data) => {
            if (data.benchmarkId === benchmarkId) {
                console.log('📝 Benchmark log:', data);

                setLogs(prevLogs => {
                    const newLog = {
                        id: `${Date.now()}-${Math.random()}`,
                        language: data.language || null,
                        message: data.message || data.text || '',
                        timestamp: data.timestamp || new Date().toISOString(),
                    };

                    return [...prevLogs, newLog].slice(-100); // Garder les 100 derniers logs
                });
            }
        });

        return unsubscribeLogs;
    }, [ws, benchmarkId]);

    // Écouter la completion spécifique
    useEffect(() => {
        if (!benchmarkId || !ws.isConnected) return;

        const unsubscribeCompleted = ws.on('benchmark_completed', (data) => {
            if (data.benchmarkId === benchmarkId) {
                console.log('✅ Benchmark completed via completion event:', data);
                setIsCompleted(true);
                setProgress(prev => ({
                    ...prev,
                    status: 'completed',
                    details: {
                        python: { status: 'completed', progress: 100 },
                        go: { status: 'completed', progress: 100 },
                        rust: { status: 'completed', progress: 100 }
                    }
                }));
            }
        });

        return unsubscribeCompleted;
    }, [ws, benchmarkId]);

    // Écouter les erreurs
    useEffect(() => {
        if (!benchmarkId || !ws.isConnected) return;

        const unsubscribeError = ws.on('benchmark_error', (data) => {
            if (data.benchmarkId === benchmarkId) {
                console.error('❌ Benchmark error:', data);
                setError(data.error || data.message || 'Unknown error occurred');
                setProgress(prev => ({ ...prev, status: 'failed' }));
            }
        });

        return unsubscribeError;
    }, [ws, benchmarkId]);

    // S'abonner au benchmark spécifique dès que possible
    useEffect(() => {
        if (!benchmarkId || !ws.isConnected) return;

        console.log(`🔔 Subscribing to benchmark: ${benchmarkId}`);

        // Envoyer la commande d'abonnement IMMÉDIATEMENT
        const subscribed = ws.emit('subscribe_benchmark', benchmarkId);

        if (!subscribed) {
            console.warn(`❌ Failed to subscribe to benchmark ${benchmarkId} - WebSocket not connected`);
        }

        return () => {
            console.log(`🔕 Unsubscribing from benchmark: ${benchmarkId}`);
            ws.emit('unsubscribe_benchmark', benchmarkId);
        };
    }, [ws, benchmarkId, ws.isConnected]); // ← Ajouter ws.isConnected comme dépendance

    // Nettoyer les logs
    const clearLogs = useCallback(() => {
        setLogs([]);
    }, []);

    // Reset l'état complet
    const resetMonitoring = useCallback(() => {
        setProgress({
            status: 'initializing',
            current: null,
            details: {
                python: { status: 'pending', progress: 0 },
                go: { status: 'pending', progress: 0 },
                rust: { status: 'pending', progress: 0 }
            }
        });
        setLogs([]);
        setIsCompleted(false);
        setError(null);
    }, []);

    return {
        // État du monitoring
        progress,
        logs,
        isCompleted,
        error,

        // État de la connexion WebSocket
        isConnected: ws.isConnected,
        connectionError: ws.connectionError,

        // Actions
        clearLogs,
        resetMonitoring,

        // Accès au WebSocket général si nécessaire
        ws,
    };
};