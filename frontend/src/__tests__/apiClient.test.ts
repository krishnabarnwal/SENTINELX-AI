/**
 * SentinelX AI — API client unit tests
 * Tests ApiError class and client utility logic (no network required)
 */
import { describe, it, expect } from 'vitest';
import { ApiError } from '@/api/client';

describe('ApiError', () => {
  it('is an instance of Error', () => {
    const err = new ApiError(404, 'Not found');
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(ApiError);
  });

  it('stores status and detail correctly', () => {
    const err = new ApiError(400, 'Bad request');
    expect(err.status).toBe(400);
    expect(err.detail).toBe('Bad request');
    expect(err.message).toBe('Bad request');
  });

  it('status 401 is unauthorized', () => {
    const err = new ApiError(401, 'Unauthorized');
    expect(err.status).toBe(401);
  });

  it('status 500 represents a server error', () => {
    const err = new ApiError(500, 'Internal server error');
    expect(err.status).toBeGreaterThanOrEqual(500);
  });
});
