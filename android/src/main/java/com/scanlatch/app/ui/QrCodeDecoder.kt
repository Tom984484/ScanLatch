package com.scanlatch.app.ui

import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import java.nio.ByteBuffer

/**
 * Pure ZXing QR decoder: only reads the Y plane of CameraX frames and rotates
 * it to display orientation. No Google Play Services dependency.
 * One instance is owned by one analyzer thread; it is not thread-safe.
 */
class QrCodeDecoder {
    private val reader = MultiFormatReader().apply { setHints(HINTS) }
    private var luminance: ByteArray = ByteArray(0)
    private var rotated: ByteArray = ByteArray(0)

    fun decode(image: ImageProxy): String? {
        if (image.planes.isEmpty()) return null
        val width = image.width
        val height = image.height
        if (width <= 0 || height <= 0) return null
        val frameSize = width * height
        if (frameSize <= 0) return null

        val plane = image.planes[0]
        val buffer = plane.buffer.duplicate()
        val rowStride = plane.rowStride
        val pixelStride = plane.pixelStride
        if (rowStride <= 0 || pixelStride <= 0) return null

        if (luminance.size != frameSize) luminance = ByteArray(frameSize)
        copyLuminance(buffer, rowStride, pixelStride, width, height, luminance)

        val rotation = ((image.imageInfo.rotationDegrees % 360) + 360) % 360
        val source = when (rotation) {
            90, 180, 270 -> {
                if (rotated.size != frameSize) rotated = ByteArray(frameSize)
                val outW: Int
                val outH: Int
                if (rotation == 180) {
                    outW = width
                    outH = height
                } else {
                    outW = height
                    outH = width
                }
                rotateLuminance(luminance, rotated, width, height, rotation)
                PlanarYUVLuminanceSource(rotated, outW, outH, 0, 0, outW, outH, false)
            }
            else -> PlanarYUVLuminanceSource(luminance, width, height, 0, 0, width, height, false)
        }

        return try {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text?.takeIf { it.isNotBlank() }
        } catch (_: ReaderException) {
            null
        } catch (_: RuntimeException) {
            null
        } finally {
            reader.reset()
        }
    }

    private fun copyLuminance(
        buffer: ByteBuffer,
        rowStride: Int,
        pixelStride: Int,
        width: Int,
        height: Int,
        out: ByteArray,
    ) {
        val limit = buffer.limit()
        if (pixelStride == 1) {
            for (y in 0 until height) {
                val rowStart = y * rowStride
                val outOffset = y * width
                if (rowStart >= 0 && rowStart + width <= limit) {
                    buffer.position(rowStart)
                    buffer.get(out, outOffset, width)
                } else {
                    for (x in 0 until width) {
                        val index = rowStart + x
                        out[outOffset + x] = if (index in 0 until limit) buffer.get(index) else 0
                    }
                }
            }
        } else {
            for (y in 0 until height) {
                val rowStart = y * rowStride
                val outOffset = y * width
                for (x in 0 until width) {
                    val index = rowStart + x * pixelStride
                    out[outOffset + x] = if (index in 0 until limit) buffer.get(index) else 0
                }
            }
        }
    }

    private fun rotateLuminance(
        src: ByteArray,
        out: ByteArray,
        width: Int,
        height: Int,
        degrees: Int,
    ) {
        when (degrees) {
            90 -> {
                val outW = height
                for (sy in 0 until height) {
                    val srcRow = sy * width
                    val outCol = height - 1 - sy
                    for (sx in 0 until width) {
                        out[sx * outW + outCol] = src[srcRow + sx]
                    }
                }
            }
            180 -> {
                for (sy in 0 until height) {
                    val srcRow = sy * width
                    val outRow = (height - 1 - sy) * width
                    for (sx in 0 until width) {
                        out[outRow + (width - 1 - sx)] = src[srcRow + sx]
                    }
                }
            }
            270 -> {
                val outW = height
                for (sy in 0 until height) {
                    val srcRow = sy * width
                    for (sx in 0 until width) {
                        out[(width - 1 - sx) * outW + sy] = src[srcRow + sx]
                    }
                }
            }
        }
    }

    private companion object {
        val HINTS: Map<DecodeHintType, Any> = mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true,
        )
    }
}

class QrCodeAnalyzer(private val onDecoded: (String) -> Unit) : ImageAnalysis.Analyzer {
    private val decoder = QrCodeDecoder()

    override fun analyze(image: ImageProxy) {
        try {
            val text = decoder.decode(image)
            if (!text.isNullOrBlank()) onDecoded(text)
        } catch (_: Throwable) {
            // A single bad frame must not kill the analyzer.
        } finally {
            image.close()
        }
    }
}
