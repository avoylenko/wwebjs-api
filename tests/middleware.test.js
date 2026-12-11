process.env.API_KEY = 'test_api_key'

const crypto = require('crypto')
const middleware = require('../src/middleware')

const run = (key) => {
  const req = { headers: key === undefined ? {} : { 'x-api-key': key } }
  const res = { status: jest.fn().mockReturnThis(), json: jest.fn() }
  const next = jest.fn()
  return middleware.apikey(req, res, next).then(() => ({ res, next }))
}

describe('apikey middleware', () => {
  afterEach(() => jest.restoreAllMocks())

  it('accepts the configured key', async () => {
    const { next } = await run('test_api_key')
    expect(next).toHaveBeenCalled()
  })

  it('rejects wrong keys, including ones of a different length', async () => {
    for (const key of ['wrong', 'test_api_kez', 'test_api_key_and_more', undefined]) {
      const { res, next } = await run(key)
      expect(next).not.toHaveBeenCalled()
      expect(res.status).toHaveBeenCalledWith(403)
    }
  })

  it('compares the key in constant time', async () => {
    const spy = jest.spyOn(crypto, 'timingSafeEqual')
    await run('wrong')
    expect(spy).toHaveBeenCalledTimes(1)
  })
})
