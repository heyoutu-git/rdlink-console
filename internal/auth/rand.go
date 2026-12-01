package auth

import "crypto/rand"

// cryptoRandRead 是 crypto/rand.Read 的薄包装。
//
// 单独抽出来是为了在测试中替换随机源时只改一处；
// 生产路径始终使用 crypto/rand（不可预测）。
func cryptoRandRead(b []byte) (int, error) { return rand.Read(b) }
