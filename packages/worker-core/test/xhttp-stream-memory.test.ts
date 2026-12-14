import { execFileSync } from 'node:child_process'
import { build } from 'esbuild'
import { expect, it } from 'vitest'

it('a long stream retains bounded cancellation state after 100,000 chunks', async () => {
  const bundle = await build({
    entryPoints: ['packages/worker-core/src/protocols/xhttp-stream-up.ts'],
    bundle: true, format: 'esm', platform: 'node', write: false,
  })
  const file = bundle.outputFiles[0]
  if (!file) throw new Error('Missing stream upload bundle')
  const moduleUrl = `data:text/javascript;base64,${Buffer.from(file.text).toString('base64')}`
  const program = `
    const { XhttpStreamUpload } = await import(${JSON.stringify(moduleUrl)});
    async function measure(count) {
      let remaining = count;
      const source = new ReadableStream({ pull(controller) {
        if (remaining-- > 0) controller.enqueue(new Uint8Array([1])); else controller.close();
      } }, { highWaterMark: 0 });
      const upload = new XhttpStreamUpload(source, new Request('https://test.invalid', { method: 'POST', body: source, duplex: 'half' }), {
        hasCapacity: () => true, connected: () => true, enqueue: () => true,
        close: () => {}, report: (error) => { throw error; }, ended: () => {},
      });
      while (!upload.done) await new Promise(resolve => setImmediate(resolve));
      return upload;
    }
    const warmup = await measure(5000); warmup.stop();
    global.gc(); const before = process.memoryUsage().heapUsed;
    const upload = await measure(100000);
    global.gc(); const growth = process.memoryUsage().heapUsed - before;
    console.log(JSON.stringify({ growth, chunks: 100000 }));
    upload.stop();
  `
  const result: unknown = JSON.parse(execFileSync(process.execPath, ['--expose-gc', '--input-type=module', '-e', program], {
    encoding: 'utf8', timeout: 15_000,
  }))
  expect(result).toMatchObject({ chunks: 100_000 })
  if (typeof result !== 'object' || result === null || !('growth' in result) || typeof result.growth !== 'number') {
    throw new Error('Missing memory measurement')
  }
  expect(result.growth).toBeLessThan(16 * 1024 * 1024)
})
