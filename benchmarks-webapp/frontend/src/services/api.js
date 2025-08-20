import axios from 'axios';

const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:3001';

const api = axios.create({
    baseURL: API_BASE_URL,
    timeout: 30000,
    headers: {
        'Content-Type': 'application/json',
    },
});

export const apiService = {
    // Health check
    async health() {
        try {
            const response = await api.get('/health');
            return response.data;
        } catch (error) {
            throw new Error(`Health check failed: ${error.message}`);
        }
    },

    // Get API info
    async info() {
        try {
            const response = await api.get('/api/info');
            return response.data;
        } catch (error) {
            throw new Error(`Failed to get API info: ${error.message}`);
        }
    },

    // Start benchmark
    async startBenchmark(config) {
        try {
            const response = await api.post('/api/benchmark', config);
            return response.data;
        } catch (error) {
            const message = error.response?.data?.message || error.message;
            throw new Error(`Failed to start benchmark: ${message}`);
        }
    },

    // Get benchmark status
    async getBenchmarkStatus(benchmarkId) {
        try {
            const response = await api.get(`/api/benchmark/${benchmarkId}`);
            return response.data;
        } catch (error) {
            const message = error.response?.data?.message || error.message;
            throw new Error(`Failed to get benchmark status: ${message}`);
        }
    },

    // Get benchmark results
    async getBenchmarkResults(benchmarkId) {
        try {
            const response = await api.get(`/api/results/${benchmarkId}`);
            return response.data;
        } catch (error) {
            const message = error.response?.data?.message || error.message;
            throw new Error(`Failed to get benchmark results: ${message}`);
        }
    },

    // Download results in different formats
    async downloadResults(benchmarkId, format = 'csv') {
        try {
            const response = await api.get(`/api/results/${benchmarkId}/download`, {
                params: { format },
                responseType: 'blob'
            });
            return response;
        } catch (error) {
            const message = error.response?.data?.message || error.message;
            throw new Error(`Failed to download results: ${message}`);
        }
    },

    // Upload file
    async uploadFile(file) {
        try {
            const formData = new FormData();
            formData.append('file', file);

            const response = await api.post('/api/upload', formData, {
                headers: {
                    'Content-Type': 'multipart/form-data',
                },
            });
            return response.data;
        } catch (error) {
            const message = error.response?.data?.message || error.message;
            throw new Error(`Failed to upload file: ${message}`);
        }
    },

    // List uploaded files
    async listFiles() {
        try {
            const response = await api.get('/api/upload');
            return response.data;
        } catch (error) {
            throw new Error(`Failed to list files: ${error.message}`);
        }
    },

    // Delete uploaded file
    async deleteFile(filename) {
        try {
            const response = await api.delete(`/api/upload/${filename}`);
            return response.data;
        } catch (error) {
            const message = error.response?.data?.message || error.message;
            throw new Error(`Failed to delete file: ${message}`);
        }
    },
};

// Error handling utilities
export const handleApiError = (error, defaultMessage = 'An error occurred') => {
    if (error.response) {
        return {
            message: error.response.data?.message || defaultMessage,
            status: error.response.status,
            details: error.response.data,
        };
    } else if (error.request) {
        return {
            message: 'Network error - please check your connection',
            status: null,
            details: null,
        };
    } else {
        return {
            message: error.message || defaultMessage,
            status: null,
            details: null,
        };
    }
};

// Connectivity check
export const checkConnectivity = async () => {
    try {
        await apiService.health();
        return { connected: true, error: null };
    } catch (error) {
        return {
            connected: false,
            error: handleApiError(error, 'Backend server is not available')
        };
    }
};

export default api;