import { useState, useEffect, useRef, useCallback } from 'react';
import { io } from 'socket.io-client';

/**
 * Hook WebSocket amélioré avec gestion des subscriptions et reconnexion automatique
 */
export const useWebSocket = () => {
    const [isConnected, setIsConnected] = useState(false);
    const [connectionError, setConnectionError] = useState(null);
    const [lastPing, setLastPing] = useState(null);

    const socketRef = useRef(null);
    const eventListenersRef = useRef(new Map());
    const reconnectTimeoutRef = useRef(null);
    const pingIntervalRef = useRef(null);

    // Configuration
    const BACKEND_URL = process.env.REACT_APP_BACKEND_URL || 'http://localhost:3001';
    const RECONNECT_INTERVAL = 5000; // 5 secondes
    const PING_INTERVAL = 30000; // 30 secondes

    /**
     * Initialise la connexion WebSocket
     */
    const connect = useCallback(() => {
        if (socketRef.current?.connected) {
            console.log('🔌 WebSocket already connected');
            return;
        }

        console.log(`🔌 Connecting to WebSocket: ${BACKEND_URL}`);

        try {
            socketRef.current = io(BACKEND_URL, {
                transports: ['websocket', 'polling'],
                timeout: 10000,
                forceNew: true
            });

            const socket = socketRef.current;

            // Gestionnaires de connexion
            socket.on('connect', () => {
                console.log('✅ WebSocket connected:', socket.id);
                setIsConnected(true);
                setConnectionError(null);

                // Arrêter les tentatives de reconnexion
                if (reconnectTimeoutRef.current) {
                    clearTimeout(reconnectTimeoutRef.current);
                    reconnectTimeoutRef.current = null;
                }

                startPing();
            });

            socket.on('connected', (data) => {
                console.log('📡 Backend welcome message:', data);
            });

            socket.on('disconnect', (reason) => {
                console.log('❌ WebSocket disconnected:', reason);
                setIsConnected(false);
                stopPing();

                // Reconnexion automatique sauf si déconnexion volontaire
                if (reason !== 'io client disconnect') {
                    scheduleReconnect();
                }
            });

            socket.on('connect_error', (error) => {
                console.error('❌ WebSocket connection error:', error);
                setIsConnected(false);
                setConnectionError(error.message);
                scheduleReconnect();
            });

            socket.on('pong', (data) => {
                setLastPing(new Date(data.timestamp));
                console.log('🏓 Pong received:', data.timestamp);
            });

            // Rétablir les event listeners existants
            for (const [event, listeners] of eventListenersRef.current.entries()) {
                for (const listener of listeners) {
                    socket.on(event, listener);
                }
            }

        } catch (error) {
            console.error('❌ Failed to create WebSocket connection:', error);
            setConnectionError(error.message);
            scheduleReconnect();
        }
    }, [BACKEND_URL]);

    /**
     * Déconnecte le WebSocket
     */
    const disconnect = useCallback(() => {
        console.log('🔌 Disconnecting WebSocket...');

        stopPing();

        if (reconnectTimeoutRef.current) {
            clearTimeout(reconnectTimeoutRef.current);
            reconnectTimeoutRef.current = null;
        }

        if (socketRef.current) {
            socketRef.current.disconnect();
            socketRef.current = null;
        }

        setIsConnected(false);
    }, []);

    /**
     * Programme une reconnexion automatique
     */
    const scheduleReconnect = useCallback(() => {
        if (reconnectTimeoutRef.current) return;

        console.log(`🔄 Scheduling reconnect in ${RECONNECT_INTERVAL}ms`);
        reconnectTimeoutRef.current = setTimeout(() => {
            reconnectTimeoutRef.current = null;
            connect();
        }, RECONNECT_INTERVAL);
    }, [connect, RECONNECT_INTERVAL]);

    /**
     * Démarre le ping périodique
     */
    const startPing = useCallback(() => {
        if (pingIntervalRef.current) return;

        pingIntervalRef.current = setInterval(() => {
            if (socketRef.current?.connected) {
                console.log('🏓 Sending ping...');
                socketRef.current.emit('ping');
            }
        }, PING_INTERVAL);
    }, [PING_INTERVAL]);

    /**
     * Arrête le ping périodique
     */
    const stopPing = useCallback(() => {
        if (pingIntervalRef.current) {
            clearInterval(pingIntervalRef.current);
            pingIntervalRef.current = null;
        }
    }, []);

    /**
     * Ajoute un event listener
     */
    const on = useCallback((event, callback) => {
        // Stocker le listener pour la reconnexion
        if (!eventListenersRef.current.has(event)) {
            eventListenersRef.current.set(event, new Set());
        }
        eventListenersRef.current.get(event).add(callback);

        // Ajouter le listener au socket actuel s'il existe
        if (socketRef.current) {
            socketRef.current.on(event, callback);
        }

        // Retourner une fonction de nettoyage
        return () => {
            eventListenersRef.current.get(event)?.delete(callback);
            if (socketRef.current) {
                socketRef.current.off(event, callback);
            }
        };
    }, []);

    /**
     * Retire un event listener
     */
    const off = useCallback((event, callback) => {
        eventListenersRef.current.get(event)?.delete(callback);
        if (socketRef.current) {
            socketRef.current.off(event, callback);
        }
    }, []);

    /**
     * Émet un événement
     */
    const emit = useCallback((event, data) => {
        if (socketRef.current?.connected) {
            console.log(`📤 Emitting '${event}':`, data);
            socketRef.current.emit(event, data);
            return true;
        } else {
            console.warn(`❌ Cannot emit '${event}': WebSocket not connected`);
            return false;
        }
    }, []);

    /**
     * S'abonne à un benchmark spécifique
     */
    const subscribeToBenchmark = useCallback((benchmarkId) => {
        console.log(`🔔 Subscribing to benchmark: ${benchmarkId}`);
        return emit('subscribe_benchmark', benchmarkId);
    }, [emit]);

    /**
     * Se désabonne d'un benchmark
     */
    const unsubscribeFromBenchmark = useCallback((benchmarkId) => {
        console.log(`🔕 Unsubscribing from benchmark: ${benchmarkId}`);
        return emit('unsubscribe_benchmark', benchmarkId);
    }, [emit]);

    /**
     * Force une reconnexion manuelle
     */
    const reconnect = useCallback(() => {
        console.log('🔄 Manual reconnect requested');
        disconnect();
        setTimeout(connect, 1000);
    }, [disconnect, connect]);

    // Connexion initiale
    useEffect(() => {
        connect();

        return () => {
            disconnect();
        };
    }, [connect, disconnect]);

    // Nettoyage lors du démontage
    useEffect(() => {
        return () => {
            stopPing();
            if (reconnectTimeoutRef.current) {
                clearTimeout(reconnectTimeoutRef.current);
            }
        };
    }, [stopPing]);

    return {
        // État de la connexion
        isConnected,
        connectionError,
        lastPing,
        socketId: socketRef.current?.id,

        // Méthodes d'événements
        on,
        off,
        emit,

        // Méthodes de connexion
        connect,
        disconnect,
        reconnect,

        // Méthodes de benchmark
        subscribeToBenchmark,
        unsubscribeFromBenchmark,

        // Accès direct au socket si nécessaire (à utiliser avec prudence)
        socket: socketRef.current
    };
};