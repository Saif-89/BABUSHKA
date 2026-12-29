import { describe, expect, it } from 'vitest';
import request from 'supertest';
import { createApp } from '../app';

describe('Babushka application API', () => {
  it('serves the unauthenticated health endpoint', async () => {
    const response = await request(createApp()).get('/health');
    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({
      status: 'ok',
      service: 'babushka-api',
    });
  });

  it('rejects an unknown API route with a structured 404', async () => {
    const response = await request(createApp()).get('/api/v1/not-a-real-route');
    expect(response.status).toBe(404);
    expect(response.body).toHaveProperty('error');
  });
});
