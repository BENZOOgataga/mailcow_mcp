import axios, { AxiosInstance, AxiosResponse } from 'axios';
import { APIConfig } from '../types/index';

export class APIRequestError extends Error {
  constructor(message: string, readonly status?: number,
    readonly kind: 'http' | 'network' | 'request' | 'resource' = 'http') {
    super(message);
    this.name = 'APIRequestError';
  }
}

// Mailcow errors commonly use { type, msg } or arrays of these objects.
// Only inspect diagnostic fields, never stringify the full upstream payload.
function errorMessage(value: unknown, depth = 0): string {
  if (depth > 3) return '';
  if (typeof value === 'string') return value.replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').slice(0, 500);
  if (Array.isArray(value)) return value.slice(0, 5).map(v => errorMessage(v, depth + 1)).filter(Boolean).join('; ').slice(0, 500);
  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    for (const key of ['message', 'msg', 'error', 'detail']) {
      const message = errorMessage(obj[key], depth + 1);
      if (message) return message;
    }
  }
  return '';
}

function mailcowFailure(value: unknown): unknown {
  const entries = Array.isArray(value) ? value : [value];
  return entries.find(entry => entry && typeof entry === 'object' &&
    ['danger', 'error'].includes(entry.type) && ('msg' in entry || 'message' in entry));
}

export class APIClient {
  private client: AxiosInstance;
  private apiKey: string;

  constructor(config: APIConfig) {
    this.client = axios.create({ 
      baseURL: config.url, 
      timeout: config.timeout,
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json'
      }
    });
    this.apiKey = config.key;
    this.setupInterceptors();
  }

  private setupInterceptors(): void {
    // Request interceptor to add authentication
    this.client.interceptors.request.use(async (config) => {
      if (this.apiKey) {
        config.headers['X-API-Key'] = this.apiKey;
      }
      return config;
    });

    // Response interceptor for error handling
    this.client.interceptors.response.use(
      (response) => {
        const failure = mailcowFailure(response.data);
        if (failure) throw this.httpError(response.status, failure);
        return response;
      },
      (error) => {
        if (error.response) {
          // Server responded with error status
          const { status, data } = error.response;
          throw this.httpError(status, data);
        } else if (error.request) {
          // Request was made but no response received
          throw new APIRequestError('Mailcow API did not respond', undefined, 'network');
        } else {
          // Something else happened
          throw new APIRequestError('Mailcow API request could not be completed', undefined, 'request');
        }
      }
    );
  }

  private httpError(status: number, data: unknown): APIRequestError {
    let message = errorMessage(data) || 'Unknown error';
    if (this.apiKey) message = message.split(this.apiKey).join('[REDACTED]');
    return new APIRequestError(`Mailcow API HTTP ${status}: ${message}`, status);
  }

  async get<T>(url: string, params?: Record<string, unknown>): Promise<T> {
    const response: AxiosResponse<T> = await this.client.get(url, { params });
    return response.data;
  }

  async post<T>(url: string, data?: unknown): Promise<T> {
    const response: AxiosResponse<T> = await this.client.post(url, data);
    return response.data;
  }

  async put<T>(url: string, data?: unknown): Promise<T> {
    const response: AxiosResponse<T> = await this.client.put(url, data);
    return response.data;
  }

  async delete<T>(url: string): Promise<T> {
    const response: AxiosResponse<T> = await this.client.delete(url);
    return response.data;
  }
} 