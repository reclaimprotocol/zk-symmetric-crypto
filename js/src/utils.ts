import { CONFIG } from './config.ts'
import type { EncryptionAlgorithm, RawPublicInput, UintArray } from './types.ts'

export const BITS_PER_WORD = 32

// we use this to pad the ciphertext
export const REDACTION_CHAR_CODE = '*'.charCodeAt(0)

export function toUintArray(buf: Uint8Array) {
	const arr = makeUintArray(buf.length / 4)
	const arrView = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
	for(let i = 0;i < arr.length;i++) {
		arr[i] = arrView.getUint32(i * 4, true)
	}

	return arr
}

export function makeUintArray(init: number | number[]) {
	return typeof init === 'number'
		? new Uint32Array(init)
		: Uint32Array.from(init)
}

/**
 * Convert a UintArray (uint32array) to a Uint8Array
 */
export function toUint8Array(buf: UintArray) {
	const arr = new Uint8Array(buf.length * 4)
	const arrView = new DataView(arr.buffer, arr.byteOffset, arr.byteLength)
	for(const [i, element] of buf.entries()) {
		arrView.setUint32(i * 4, element, true)
	}

	return arr
}


export function padU8ToU32Array(buf: Uint8Array): Uint8Array {

	if(buf.length % 4 === 0) {
		return buf
	}

	return makeUint8Array(
		[
			...Array.from(buf),
			...new Array(4 - buf.length % 4).fill(REDACTION_CHAR_CODE)
		]
	)
}

export function makeUint8Array(init: number | number[]) {
	return typeof init === 'number'
		? new Uint8Array(init)
		: Uint8Array.from(init)
}

export function padArray(buf: UintArray, size: number): UintArray {
	return makeUintArray(
		[
			...Array.from(buf),
			...new Array(size - buf.length).fill(REDACTION_CHAR_CODE)
		]
	)
}

/**
 * Converts a Uint8Array (or byte array) to an array of bits in BE bit order.
 * Pre-allocates the output array and unrolls bit extraction per byte.
 */
export function uint8ArrayToBits(buff: Uint8Array | number[]) {
	const len = buff.length
	const res = new Array<number>(len * 8)
	for(let i = 0, o = 0; i < len; i++, o += 8) {
		const b = buff[i]
		res[o] = (b >>> 7) & 1
		res[o + 1] = (b >>> 6) & 1
		res[o + 2] = (b >>> 5) & 1
		res[o + 3] = (b >>> 4) & 1
		res[o + 4] = (b >>> 3) & 1
		res[o + 5] = (b >>> 2) & 1
		res[o + 6] = (b >>> 1) & 1
		res[o + 7] = b & 1
	}

	return res
}

/**
 * Converts an array of bits (BE bit order) to a Uint8Array
 * using direct bitwise assembly without intermediate array slicing.
 */
export function bitsToUint8Array(bits: number[]) {
	const len = bits.length >>> 3
	const arr = new Uint8Array(len)
	for(let i = 0, o = 0; o < len; i += 8, o++) {
		arr[o] = (bits[i] << 7)
			| (bits[i + 1] << 6)
			| (bits[i + 2] << 5)
			| (bits[i + 3] << 4)
			| (bits[i + 4] << 3)
			| (bits[i + 5] << 2)
			| (bits[i + 6] << 1)
			| bits[i + 7]
	}

	return arr
}

/**
 * Converts a Uint32Array (or number array) to an array of 32-bit arrays.
 * Each word is expanded MSB-first via bitwise shifts.
 */
export function uintArrayToBits(uintArray: UintArray | number[]) {
	const len = uintArray.length
	const bits = new Array<number[]>(len)
	for(let i = 0; i < len; i++) {
		bits[i] = numToBitsNumerical(uintArray[i])
	}

	return bits
}

/**
 * Converts a flat array of bits into a Uint32Array (32 bits per word, MSB-first)
 * using bitwise accumulation without intermediate slice allocations.
 */
export function bitsToUintArray(bits: number[]) {
	const wordCount = Math.floor(bits.length / BITS_PER_WORD)
	const uintArray = new Uint32Array(wordCount)
	for(let i = 0, o = 0; o < wordCount; i += BITS_PER_WORD, o++) {
		let word = 0
		for(let j = 0; j < BITS_PER_WORD; j++) {
			word = (word << 1) | bits[i + j]
		}

		uintArray[o] = word >>> 0
	}

	return uintArray
}

export function serialiseValuesToBits(
	algorithm: EncryptionAlgorithm,
	...data: (Uint8Array | number)[]
) {
	const { uint8ArrayToBits } = CONFIG[algorithm]

	const bits: number[] = []
	for(const element of data) {
		if(typeof element === 'number') {
			bits.push(...serialiseNumberToBits(algorithm, element))
		} else {
			bits.push(...uint8ArrayToBits(element))
		}
	}

	return bits
}

function serialiseNumberToBits(
	algorithm: EncryptionAlgorithm,
	num: number
) {
	const { uint8ArrayToBits } = CONFIG[algorithm]
	return uint8ArrayToBits(serialiseNumberTo4Bytes(algorithm, num))
		.flat()
}

export function serialiseNumberTo4Bytes(
	algorithm: EncryptionAlgorithm,
	num: number
) {
	const { isLittleEndian } = CONFIG[algorithm]
	const counterArr = new Uint8Array(4)
	const counterView = new DataView(counterArr.buffer)
	counterView.setUint32(0, num, isLittleEndian)
	return counterArr
}

/**
 * Expands a non-negative integer into `bitCount` bits (MSB-first).
 * Uses unsigned 32-bit bitwise shifts for `bitCount <= 32`.
 */
function numToBitsNumerical(num: number, bitCount = BITS_PER_WORD) {
	const bits = new Array<number>(bitCount)
	if(bitCount <= 32) {
		const u = num >>> 0
		for(let j = 0; j < bitCount; j++) {
			bits[j] = (u >>> (bitCount - 1 - j)) & 1
		}

		return bits
	}

	let rem = num
	for(let j = 0, i = 2 ** (bitCount - 1); j < bitCount; j++, i /= 2) {
		const bit = rem >= i ? 1 : 0
		bits[j] = bit
		rem -= bit * i
	}

	return bits
}

/**
 * Converts an MSB-first bit array into an unsigned integer.
 * Uses bitwise shift-and-or for up to 32 bits.
 */
export function bitsToNum(bits: number[]) {
	const len = bits.length
	if(len <= 32) {
		let num = 0
		for(let i = 0; i < len; i++) {
			num = (num << 1) | bits[i]
		}

		return num >>> 0
	}

	let num = 0
	for(let i = 0; i < len; i++) {
		num = num * 2 + bits[i]
	}

	return num
}

/**
 * Combines a 12 byte nonce with a 4 byte counter
 * to make a 16 byte IV.
 */
export function getFullCounterIv(nonce: Uint8Array, counter: number) {
	const iv = Buffer.alloc(16)
	iv.set(nonce, 0)
	iv.writeUInt32BE(counter, 12)

	return iv
}

/**
 * Get the counter to use for a given chunk.
 * @param algorithm
 * @param offsetInChunks
 * @returns
 */
export function getCounterForByteOffset(
	algorithm: EncryptionAlgorithm,
	offsetInBytes: number
) {
	const { startCounter } = CONFIG[algorithm]
	const blockSizeBytes = getBlockSizeBytes(algorithm)
	if(offsetInBytes % blockSizeBytes !== 0) {
		throw new Error(
			`offset(${offsetInBytes}) must be a multiple of `
			+ `block size(${blockSizeBytes})`
		)
	}

	return startCounter + (offsetInBytes / blockSizeBytes)
}

/**
 * get the block size of the cipher block in bytes
 * eg. chacha20 is 64 bytes, aes is 16 bytes
 */
export function getBlockSizeBytes(alg: EncryptionAlgorithm) {
	const { chunkSize, bitsPerWord, blocksPerChunk } = CONFIG[alg]
	return chunkSize * bitsPerWord / (8 * blocksPerChunk)
}

export function splitCiphertextToBlocks(
	algorithm: EncryptionAlgorithm,
	ciphertext: Uint8Array,
	iv: Uint8Array
) {
	const blockSize = getBlockSizeBytes(algorithm)
	const inputs: RawPublicInput[] = []
	for(let i = 0; i < ciphertext.length; i += blockSize) {
		inputs.push(
			{ iv, ciphertext: ciphertext.slice(i, i + blockSize), offsetBytes: i }
		)
	}

	return inputs
}

export function ceilToBlockSizeMultiple(
	value: number, alg: EncryptionAlgorithm
) {
	const blockSize = getBlockSizeBytes(alg)
	return Math.ceil(value / blockSize) * blockSize
}
