// Package aessiv implements AES-SIV (Synthetic Initialization Vector) mode
// as defined in RFC 5297. AES-SIV provides nonce-reuse misuse-resistant
// authenticated encryption.
package aessiv

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"unsafe"
)

const (
	// TagSize is the size of the authentication tag (SIV) in bytes.
	TagSize = blockSize

	// MaxAssociatedData is the maximum number of associated data items allowed by RFC 5297.
	MaxAssociatedData = 126

	// KeySize256 is the key size for AES-SIV with AES-128 (256 bits total).
	KeySize256 = 32

	// KeySize384 is the key size for AES-SIV with AES-192 (384 bits total).
	KeySize384 = 48

	// KeySize512 is the key size for AES-SIV with AES-256 (512 bits total).
	KeySize512 = 64
)

var (
	// ErrInvalidKeySize is returned when the key size is not valid.
	ErrInvalidKeySize = errors.New("aessiv: invalid key size")

	// ErrOpen is returned when decryption fails (authentication error).
	ErrOpen = errors.New("aessiv: message authentication failed")

	// ErrCiphertextTooShort is returned when the ciphertext is shorter than the tag.
	ErrCiphertextTooShort = errors.New("aessiv: ciphertext too short")

	// ErrTooManyAssociatedData is returned when there are more than MaxAssociatedData items.
	ErrTooManyAssociatedData = errors.New("aessiv: too many associated data items (max 126)")
)

// AESSIV implements the AES-SIV AEAD construction.
// It implements the cipher.AEAD interface.
type AESSIV struct {
	cmac *cmac
	ctr  cipher.Block
}

var _ cipher.AEAD = (*AESSIV)(nil)

// New creates a new AES-SIV instance with the given key.
// The key must be 32, 48, or 64 bytes long (for AES-128, AES-192, or AES-256).
func New(key []byte) (*AESSIV, error) {
	keyLen := len(key)
	if keyLen != KeySize256 && keyLen != KeySize384 && keyLen != KeySize512 {
		return nil, ErrInvalidKeySize
	}

	halfLen := keyLen / 2

	cmac, err := newCMAC(key[:halfLen])
	if err != nil {
		return nil, err
	}

	ctr, err := aes.NewCipher(key[halfLen:])
	if err != nil {
		return nil, err
	}

	return &AESSIV{
		cmac: cmac,
		ctr:  ctr,
	}, nil
}

// s2vStart runs the S2V algorithm from RFC 5297 on everything but the plaintext.
func (s *AESSIV) s2vStart(associatedData [][]byte) [blockSize]byte {
	var zero [blockSize]byte
	D := s.cmac.MAC(zero[:])

	for _, ad := range associatedData {
		D = dbl(D)
		adMAC := s.cmac.MAC(ad)
		xorBlock(&D, &adMAC)
	}
	return D
}

// s2vFinish adds the plaintext to the result of s2vStart, and returns the tag.
func (s *AESSIV) s2vFinish(D [blockSize]byte, plaintext []byte) [blockSize]byte {
	if len(plaintext) >= blockSize {
		// T = Sn xorend D
		T := make([]byte, len(plaintext))
		copy(T, plaintext)
		subtle.XORBytes(T[len(T)-blockSize:], T[len(T)-blockSize:], D[:])
		return s.cmac.MAC(T)
	}

	// T = dbl(D) xor pad(Sn)
	D = dbl(D)
	var T [blockSize]byte
	copy(T[:], plaintext)
	T[len(plaintext)] = 0x80
	xorBlock(&T, &D)
	return s.cmac.MAC(T[:])
}

// xorKeyStream encrypts or decrypts src into dst, using the tag as the starting counter.
func (s *AESSIV) xorKeyStream(dst, src []byte, tag [blockSize]byte) {
	if len(src) == 0 {
		return
	}
	if anyOverlap(dst, src) {
		copy(dst, src)
		src = dst
	}
	// RFC 5297 clears these two bits so that the counter can be incremented with regular 32-bit or 64-bit additions.
	tag[8] &= 0x7F
	tag[12] &= 0x7F
	cipher.NewCTR(s.ctr, tag[:]).XORKeyStream(dst, src)
}

// associatedDataForAEAD returns the list of items to authenticate for Seal and Open.
// Empty additional data is kept when there is a nonce, so that a nonce alone can't be mistaken for additional data alone.
func associatedDataForAEAD(nonce, additionalData []byte) [][]byte {
	if len(nonce) > 0 {
		return [][]byte{additionalData, nonce}
	}
	if len(additionalData) > 0 {
		return [][]byte{additionalData}
	}
	return nil
}

// Seal encrypts plaintext, and appends the authentication tag and the ciphertext to dst.
//
// The nonce and the additional data are optional, and empty slices are the same as nil.
// With a nonce, the result is the same as SealWithAssociatedDataList with the additional data and the nonce, in that order.
//
// To encrypt in place, use plaintext[:0] as dst.
// Seal panics if the output overlaps the plaintext in any other way, or if it overlaps the additional data.
func (s *AESSIV) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	return s.seal(dst, associatedDataForAEAD(nonce, additionalData), plaintext, additionalData)
}

// SealWithAssociatedDataList is like Seal, but accepts any number of associated data items, up to MaxAssociatedData.
// It panics if there are more, or if the output overlaps any of them, including a nonce.
//
// Every item counts, even the empty ones.
// If you use a nonce, it should be the last item.
func (s *AESSIV) SealWithAssociatedDataList(dst []byte, associatedData [][]byte, plaintext []byte) []byte {
	if len(associatedData) > MaxAssociatedData {
		panic(ErrTooManyAssociatedData.Error())
	}
	return s.seal(dst, associatedData, plaintext, associatedData...)
}

// seal panics if the output overlaps any of the noOverlap slices.
// The nonce isn't one of them, because cipher.AEAD lets callers overwrite it.
func (s *AESSIV) seal(dst []byte, associatedData [][]byte, plaintext []byte, noOverlap ...[]byte) []byte {
	ret, out := sliceForAppend(dst, TagSize+len(plaintext))
	checkOverlap(out, plaintext, noOverlap)

	tag := s.s2vFinish(s.s2vStart(associatedData), plaintext)
	s.xorKeyStream(out[TagSize:], plaintext, tag)
	copy(out, tag[:]) // Must come last, because this overwrites the plaintext when encrypting in place

	return ret
}

// Open decrypts and authenticates ciphertext, and appends the plaintext to dst.
// The nonce and the additional data must be the ones that were given to Seal.
//
// To decrypt in place, use ciphertext[:0] as dst.
// Open panics if the output overlaps the ciphertext in any other way, or if it overlaps the additional data.
func (s *AESSIV) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return s.open(dst, associatedDataForAEAD(nonce, additionalData), ciphertext, additionalData)
}

// OpenWithAssociatedDataList is like Open, but for ciphertexts made with SealWithAssociatedDataList.
// It returns ErrTooManyAssociatedData if there are more than MaxAssociatedData items, and panics if the output overlaps any of them.
func (s *AESSIV) OpenWithAssociatedDataList(dst []byte, associatedData [][]byte, ciphertext []byte) ([]byte, error) {
	if len(associatedData) > MaxAssociatedData {
		return nil, ErrTooManyAssociatedData
	}
	return s.open(dst, associatedData, ciphertext, associatedData...)
}

// open has the same overlap rules as seal.
func (s *AESSIV) open(dst []byte, associatedData [][]byte, ciphertext []byte, noOverlap ...[]byte) ([]byte, error) {
	if len(ciphertext) < TagSize {
		return nil, ErrCiphertextTooShort
	}

	ret, plaintext := sliceForAppend(dst, len(ciphertext)-TagSize)
	checkOverlap(plaintext, ciphertext, noOverlap)

	state := s.s2vStart(associatedData) // Must come first, because decrypting can overwrite the nonce
	tag := [blockSize]byte(ciphertext[:TagSize])
	s.xorKeyStream(plaintext, ciphertext[TagSize:], tag)
	expectedTag := s.s2vFinish(state, plaintext)

	if subtle.ConstantTimeCompare(tag[:], expectedTag[:]) != 1 {
		clear(plaintext)
		return nil, ErrOpen
	}

	return ret, nil
}

// checkOverlap panics if the output overlaps the input or any of the other slices.
// The output and the input can still start at the same place, for in-place use.
func checkOverlap(out, input []byte, others [][]byte) {
	invalid := anyOverlap(out, input) && &out[0] != &input[0]
	for _, other := range others {
		invalid = invalid || anyOverlap(out, other)
	}
	if invalid {
		panic("aessiv: invalid buffer overlap")
	}
}

func anyOverlap(x, y []byte) bool {
	return len(x) > 0 && len(y) > 0 &&
		uintptr(unsafe.Pointer(&x[0])) <= uintptr(unsafe.Pointer(&y[len(y)-1])) &&
		uintptr(unsafe.Pointer(&y[0])) <= uintptr(unsafe.Pointer(&x[len(x)-1]))
}

// sliceForAppend extends the input slice to accommodate n more bytes.
// Returns the extended slice and the n-byte slice to write to.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

// NonceSize returns 0, because the nonce is optional.
// Seal and Open accept nonces of any size.
func (s *AESSIV) NonceSize() int {
	return 0
}

// Overhead returns the maximum difference between plaintext and ciphertext lengths.
func (s *AESSIV) Overhead() int {
	return TagSize
}
