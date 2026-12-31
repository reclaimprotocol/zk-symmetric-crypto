import assert from 'node:assert'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import {
	bitsToNum,
	bitsToUint8Array,
	bitsToUintArray,
	serialiseNumberTo4Bytes,
	serialiseValuesToBits,
	toUint8Array,
	toUintArray,
	uint8ArrayToBits,
	uintArrayToBits,
} from '../utils.ts'

function refUint8ArrayToBits(buff: Uint8Array | number[]) {
	const res: number[] = []
	for(const element of buff) {
		for(let j = 0; j < 8; j++) {
			res.push((element >> (7 - j)) & 1 ? 1 : 0)
		}
	}

	return res
}

function refNumToBits(num: number, bitCount = 32) {
	const bits: number[] = []
	for(let i = 2 ** (bitCount - 1); i >= 1; i /= 2) {
		const bit = num >= i ? 1 : 0
		bits.push(bit)
		num -= bit * i
	}

	return bits
}

describe('Bit Manipulation Utils', () => {
	it('uint8ArrayToBits matches reference for all 256 byte values and number[]', () => {
		const allBytes = new Uint8Array(256)
		for(let i = 0; i < 256; i++) {
			allBytes[i] = i
		}

		assert.deepStrictEqual(uint8ArrayToBits(allBytes), refUint8ArrayToBits(allBytes))
		assert.deepStrictEqual(uint8ArrayToBits(Array.from(allBytes)), refUint8ArrayToBits(allBytes))
		assert.deepStrictEqual(uint8ArrayToBits(new Uint8Array(0)), [])
	})

	it('bitsToUint8Array round-trips all 256 byte values and random buffers', () => {
		const allBytes = new Uint8Array(256)
		for(let i = 0; i < 256; i++) {
			allBytes[i] = i
		}

		assert.deepStrictEqual(bitsToUint8Array(uint8ArrayToBits(allBytes)), allBytes)

		const rand = new Uint8Array(randomBytes(257))
		assert.deepStrictEqual(bitsToUint8Array(uint8ArrayToBits(rand)), rand)
		assert.deepStrictEqual(bitsToUint8Array([]), new Uint8Array(0))
	})

	it('uintArrayToBits matches reference for edge uint32 values and random words', () => {
		const edgeWords = Uint32Array.from([
			0x00000000,
			0x00000001,
			0x7fffffff,
			0x80000000,
			0x80000001,
			0x55555555,
			0xaaaaaaaa,
			0xdeadbeef,
			0xffffffff,
		])

		const expected = Array.from(edgeWords, w => refNumToBits(w, 32))
		assert.deepStrictEqual(uintArrayToBits(edgeWords), expected)
		assert.deepStrictEqual(uintArrayToBits(Array.from(edgeWords)), expected)
		assert.deepStrictEqual(uintArrayToBits(new Uint32Array(0)), [])
	})

	it('bitsToUintArray round-trips edge uint32 values and random arrays', () => {
		const edgeWords = Uint32Array.from([
			0x00000000,
			0x00000001,
			0x7fffffff,
			0x80000000,
			0xffffffff,
			0x12345678,
			0xfedcba98,
		])

		const bits = uintArrayToBits(edgeWords).flat()
		assert.deepStrictEqual(bitsToUintArray(bits), edgeWords)

		const randBytes = new Uint8Array(randomBytes(256))
		const randWords = toUintArray(randBytes)
		assert.deepStrictEqual(bitsToUintArray(uintArrayToBits(randWords).flat()), randWords)
		assert.deepStrictEqual(toUint8Array(randWords), randBytes)
		assert.deepStrictEqual(bitsToUintArray([]), new Uint32Array(0))
	})

	it('bitsToNum handles 0..32 bits and >32 bits accurately', () => {
		assert.strictEqual(bitsToNum([]), 0)
		assert.strictEqual(bitsToNum([1]), 1)
		assert.strictEqual(bitsToNum([1, 0, 1, 0, 1, 0, 1, 0]), 0xaa)
		assert.strictEqual(bitsToNum(new Array(32).fill(1)), 0xffffffff)
		assert.strictEqual(bitsToNum([1, ...new Array(31).fill(0)]), 0x80000000)
		// 40-bit integer: 2^39 + 1
		assert.strictEqual(bitsToNum([1, ...new Array(38).fill(0), 1]), 2 ** 39 + 1)
	})

	it('serialiseValuesToBits handles LE (chacha20) and BE (aes) counters', () => {
		const num = 0x01020304
		assert.deepStrictEqual(
			serialiseNumberTo4Bytes('chacha20', num),
			new Uint8Array([0x04, 0x03, 0x02, 0x01])
		)
		assert.deepStrictEqual(
			serialiseNumberTo4Bytes('aes-128-ctr', num),
			new Uint8Array([0x01, 0x02, 0x03, 0x04])
		)

		const nonce = new Uint8Array(randomBytes(12))
		const chachaBits = serialiseValuesToBits('chacha20', nonce, 0xffffffff)
		assert.strictEqual(chachaBits.length, (12 + 4) * 8)

		const aesBits = serialiseValuesToBits('aes-256-ctr', nonce, 0xffffffff)
		assert.strictEqual(aesBits.length, (12 + 4) * 8)
		assert.deepStrictEqual(bitsToUint8Array(aesBits.slice(96)), new Uint8Array([0xff, 0xff, 0xff, 0xff]))
	})
})
