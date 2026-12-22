import { createServer } from 'node:http';
import type { IncomingMessage, Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { S3StorageProvider } from '../src/storage/s3Storage.js';

/** Runs the real AWS client against a small local server that speaks the S3 REST API. */
describe('S3StorageProvider', () => {
  const objects = new Map<string, { body: Buffer; type: string | undefined }>();
  let server: Server;
  let storage: S3StorageProvider;
  let lastRequest: IncomingMessage;

  beforeAll(async () => {
    server = createServer(async (req, res) => {
      lastRequest = req;
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const key = new URL(req.url!, 'http://localhost').pathname;
      const object = objects.get(key);

      if (req.method === 'PUT') {
        objects.set(key, { body: Buffer.concat(chunks), type: req.headers['content-type'] });
        res.end();
      } else if (req.method === 'DELETE') {
        objects.delete(key);
        res.writeHead(204).end();
      } else if (object) {
        res.end(object.body);
      } else {
        res.writeHead(404, { 'content-type': 'application/xml' });
        res.end('<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>Not &amp; found</Message></Error>');
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    storage = new S3StorageProvider({
      region: 'us-east-1',
      bucket: 'media',
      endpoint: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
      forcePathStyle: true,
      credentials: { accessKeyId: 'test', secretAccessKey: 'test' },
    });
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });

  it('uploads, downloads and deletes binary data', async () => {
    const data = Buffer.from([0, 255, 128, 10, 13]);
    const { storageKey, url } = await storage.upload(data.toString('base64'), 'a/photo 1.png', 'image/png');

    expect(storageKey).toBe('a/photo 1.png');
    expect(url).toContain('media');
    expect(objects.get('/media/a/photo%201.png')).toEqual({ body: data, type: 'image/png' });
    expect(lastRequest.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 /);
    expect(await storage.download(storageKey)).toBe(data.toString('base64'));

    await storage.delete(storageKey);
    expect(objects.size).toBe(0);
  });

  it('reports the error that S3 returns', async () => {
    await expect(storage.download('missing')).rejects.toMatchObject({
      name: 'NoSuchKey',
      message: 'Not & found',
    });
  });
});
