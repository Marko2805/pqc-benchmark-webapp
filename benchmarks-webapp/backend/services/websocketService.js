class WebSocketService {
    constructor() {
        this.io = null;
        this.connections = new Map();
        this.benchmarkSubscriptions = new Map(); // Track qui est abonné à quoi
    }

    /**
     * Initialise le service WebSocket
     */
    initialize(io) {
        this.io = io;

        io.on('connection', (socket) => {
            console.log(`🔌 WebSocket client connected: ${socket.id}`);
            this.connections.set(socket.id, {
                socket,
                connectedAt: new Date(),
                subscribedTo: new Set()
            });

            // Gestionnaires d'événements
            socket.on('subscribe_benchmark', (benchmarkId) => {
                this.subscribeToBenchmark(socket.id, benchmarkId);
            });

            socket.on('unsubscribe_benchmark', (benchmarkId) => {
                this.unsubscribeFromBenchmark(socket.id, benchmarkId);
            });

            socket.on('ping', () => {
                socket.emit('pong', { timestamp: new Date().toISOString() });
            });

            socket.on('disconnect', (reason) => {
                console.log(`🔌 WebSocket client disconnected: ${socket.id} (${reason})`);
                this.handleDisconnection(socket.id);
            });

            socket.on('error', (error) => {
                console.error(`🔌 WebSocket error for ${socket.id}:`, error);
            });

            // Envoyer un message de bienvenue
            socket.emit('connected', {
                message: 'Connected to Benchmarks WebApp Backend',
                socketId: socket.id,
                timestamp: new Date().toISOString()
            });
        });

        console.log('✅ WebSocket service initialized');
    }

    /**
     * Abonne un client à un benchmark spécifique
     */
    subscribeToBenchmark(socketId, benchmarkId) {
        const connection = this.connections.get(socketId);
        if (!connection) {
            console.error(`❌ Connection ${socketId} not found for subscription`);
            return;
        }

        connection.subscribedTo.add(benchmarkId);

        // Ajouter à la map de subscriptions
        if (!this.benchmarkSubscriptions.has(benchmarkId)) {
            this.benchmarkSubscriptions.set(benchmarkId, new Set());
        }
        this.benchmarkSubscriptions.get(benchmarkId).add(socketId);

        console.log(`📡 Socket ${socketId} subscribed to benchmark ${benchmarkId}`);

        // Confirmer l'abonnement
        connection.socket.emit('subscription_confirmed', {
            benchmarkId,
            message: `Subscribed to benchmark ${benchmarkId}`,
            timestamp: new Date().toISOString()
        });
    }

    /**
     * Désabonne un client d'un benchmark
     */
    unsubscribeFromBenchmark(socketId, benchmarkId) {
        const connection = this.connections.get(socketId);
        if (connection) {
            connection.subscribedTo.delete(benchmarkId);
        }

        // Retirer de la map de subscriptions
        const subscribers = this.benchmarkSubscriptions.get(benchmarkId);
        if (subscribers) {
            subscribers.delete(socketId);
            if (subscribers.size === 0) {
                this.benchmarkSubscriptions.delete(benchmarkId);
            }
        }

        console.log(`📡 Socket ${socketId} unsubscribed from benchmark ${benchmarkId}`);
    }

    /**
     * Gère la déconnexion d'un client
     */
    handleDisconnection(socketId) {
        const connection = this.connections.get(socketId);
        if (connection) {
            // Nettoyer toutes les subscriptions
            for (const benchmarkId of connection.subscribedTo) {
                this.unsubscribeFromBenchmark(socketId, benchmarkId);
            }
        }

        this.connections.delete(socketId);
    }

    /**
     * Diffuse un message à tous les clients connectés
     */
    broadcast(event, data) {
        if (!this.io) {
            console.error('❌ WebSocket not initialized');
            return;
        }

        this.io.emit(event, {
            ...data,
            timestamp: new Date().toISOString()
        });

        console.log(`📢 Broadcasted '${event}' to ${this.connections.size} clients`);
    }

    /**
     * Diffuse un message aux clients abonnés à un benchmark spécifique
     */
    broadcastToBenchmark(benchmarkId, event, data) {
        if (!this.io) {
            console.error('❌ WebSocket not initialized');
            return;
        }

        const subscribers = this.benchmarkSubscriptions.get(benchmarkId);
        if (!subscribers || subscribers.size === 0) {
            console.log(`📡 No subscribers for benchmark ${benchmarkId}`);
            return;
        }

        const message = {
            ...data,
            benchmarkId,
            timestamp: new Date().toISOString()
        };

        let sentCount = 0;
        for (const socketId of subscribers) {
            const connection = this.connections.get(socketId);
            if (connection && connection.socket.connected) {
                connection.socket.emit(event, message);
                sentCount++;
            } else {
                // Nettoyer les connexions mortes
                subscribers.delete(socketId);
            }
        }

        console.log(`📡 Sent '${event}' to ${sentCount} subscribers of benchmark ${benchmarkId}`);
    }

    /**
     * Envoie un message à un client spécifique
     */
    sendToSocket(socketId, event, data) {
        const connection = this.connections.get(socketId);
        if (!connection) {
            console.error(`❌ Socket ${socketId} not found`);
            return;
        }

        connection.socket.emit(event, {
            ...data,
            timestamp: new Date().toISOString()
        });
    }

    /**
     * Diffuse le progrès d'un benchmark
     */
    broadcastProgress(benchmarkId, progressData) {
        this.broadcastToBenchmark(benchmarkId, 'benchmark-progress', {
            benchmarkId,
            ...progressData
        });
    }

    /**
     * Diffuse les logs d'un benchmark
     */
    broadcastLog(benchmarkId, logData) {
        this.broadcastToBenchmark(benchmarkId, 'benchmark_log', {
            benchmarkId,
            ...logData
        });
    }

    /**
     * Diffuse la completion d'un benchmark
     */
    broadcastCompletion(benchmarkId, resultData) {
        this.broadcastToBenchmark(benchmarkId, 'benchmark_completed', {
            benchmarkId,
            ...resultData
        });
    }

    /**
     * Diffuse une erreur de benchmark
     */
    broadcastError(benchmarkId, errorData) {
        this.broadcastToBenchmark(benchmarkId, 'benchmark_error', {
            benchmarkId,
            ...errorData
        });
    }

    /**
     * Obtient le statut des connexions
     */
    getConnectionsStatus() {
        return {
            totalConnections: this.connections.size,
            activeBenchmarks: this.benchmarkSubscriptions.size,
            connections: Array.from(this.connections.entries()).map(([id, conn]) => ({
                id,
                connectedAt: conn.connectedAt,
                subscribedTo: Array.from(conn.subscribedTo),
                connected: conn.socket.connected
            }))
        };
    }

    /**
     * Nettoie les connexions mortes
     */
    cleanup() {
        for (const [socketId, connection] of this.connections.entries()) {
            if (!connection.socket.connected) {
                console.log(`🧹 Cleaning up dead connection: ${socketId}`);
                this.handleDisconnection(socketId);
            }
        }
    }
}

module.exports = new WebSocketService();