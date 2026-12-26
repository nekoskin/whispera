package protocol

import "math"

// qMat stores a weight matrix in contiguous row-major symmetric per-row int8 format
// for compact storage (4x smaller than float32, 8x smaller than float64) and
// cache-friendly fused matrix-vector inference in pure Go.
type qMat struct {
	rows  int
	cols  int
	data  []int8
	scale []float32
}

func quantizeMat(m [][]float64) qMat {
	rows := len(m)
	cols := 0
	if rows > 0 {
		cols = len(m[0])
	}
	q := qMat{
		rows:  rows,
		cols:  cols,
		data:  make([]int8, rows*cols),
		scale: make([]float32, rows),
	}
	for i := 0; i < rows; i++ {
		maxAbs := 0.0
		row := m[i]
		for j := 0; j < cols; j++ {
			a := math.Abs(row[j])
			if a > maxAbs {
				maxAbs = a
			}
		}
		if maxAbs == 0 {
			continue
		}
		sc := float32(maxAbs / 127.0)
		q.scale[i] = sc
		inv := 1.0 / float64(sc)
		off := i * cols
		for j := 0; j < cols; j++ {
			v := math.Round(row[j] * inv)
			if v > 127 {
				v = 127
			} else if v < -127 {
				v = -127
			}
			q.data[off+j] = int8(v)
		}
	}
	return q
}

func (q qMat) dequantize() [][]float64 {
	out := make([][]float64, q.rows)
	for i := 0; i < q.rows; i++ {
		row := make([]float64, q.cols)
		sc := float64(q.scale[i])
		off := i * q.cols
		if sc != 0 {
			for j := 0; j < q.cols; j++ {
				row[j] = float64(q.data[off+j]) * sc
			}
		}
		out[i] = row
	}
	return out
}

// matVec performs a 4-way unrolled fused int8 matrix-vector product.
func (q qMat) matVec(x []float64) []float64 {
	out := make([]float64, q.rows)
	cols := q.cols
	n4 := cols &^ 3
	for i := 0; i < q.rows; i++ {
		sc := float64(q.scale[i])
		if sc == 0 {
			continue
		}
		d := q.data[i*cols : i*cols+cols]
		s0, s1, s2, s3 := 0.0, 0.0, 0.0, 0.0
		for j := 0; j < n4; j += 4 {
			s0 += float64(d[j]) * x[j]
			s1 += float64(d[j+1]) * x[j+1]
			s2 += float64(d[j+2]) * x[j+2]
			s3 += float64(d[j+3]) * x[j+3]
		}
		sum := (s0 + s1) + (s2 + s3)
		for j := n4; j < cols; j++ {
			sum += float64(d[j]) * x[j]
		}
		out[i] = sum * sc
	}
	return out
}
