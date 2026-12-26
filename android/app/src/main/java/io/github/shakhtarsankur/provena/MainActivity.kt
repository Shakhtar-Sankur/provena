package io.github.shakhtarsankur.provena

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import java.io.File
import java.time.Instant
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    private lateinit var preview: PreviewView
    private lateinit var status: TextView
    private lateinit var shutter: Button
    private lateinit var share: Button
    private var capture: ImageCapture? = null
    private val worker = Executors.newSingleThreadExecutor()
    private val key = DeviceKey()
    private var lastFiles: List<File> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        preview = findViewById(R.id.preview)
        status = findViewById(R.id.status)
        shutter = findViewById(R.id.shutter)
        share = findViewById(R.id.share)
        shutter.setOnClickListener { takePhoto() }
        share.setOnClickListener { shareLast() }
        worker.execute { key.ensure() }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) startCamera()
        else ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.CAMERA), 1)
    }

    override fun onRequestPermissionsResult(code: Int, perms: Array<String>, results: IntArray) {
        super.onRequestPermissionsResult(code, perms, results)
        if (results.firstOrNull() == PackageManager.PERMISSION_GRANTED) startCamera()
        else status.text = getString(R.string.camera_denied)
    }

    private fun startCamera() {
        val future = ProcessCameraProvider.getInstance(this)
        future.addListener({
            val provider = future.get()
            val pv = Preview.Builder().build().also { it.surfaceProvider = preview.surfaceProvider }
            val ic = ImageCapture.Builder().setCaptureMode(ImageCapture.CAPTURE_MODE_MAXIMIZE_QUALITY).build()
            provider.unbindAll()
            provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, pv, ic)
            capture = ic
            status.text = getString(R.string.ready)
        }, ContextCompat.getMainExecutor(this))
    }

    private fun takePhoto() {
        val ic = capture ?: return
        shutter.isEnabled = false
        status.text = getString(R.string.sealing)
        ic.takePicture(worker, object : ImageCapture.OnImageCapturedCallback() {
            override fun onCaptureSuccess(image: ImageProxy) {
                val capturedAt = Instant.now()
                val buf = image.planes[0].buffer
                val jpeg = ByteArray(buf.remaining()).also { buf.get(it) }
                image.close()
                try {
                    key.ensure()
                    val signed = Proof.sign(jpeg, key.privateKey, key.publicKey, capturedAt, null, key.attestation)
                    // Level 2: an independent time-stamp over the signature (skipped when offline)
                    val token = TimeStamp.fetch(java.util.Base64.getUrlDecoder().decode(signed.signature))
                    val proofJson = if (token != null) TimeStamp.withTimestamp(signed.json, token) else signed.json
                    val dir = File(getExternalFilesDir("Pictures"), "Provena").apply { mkdirs() }
                    val stamp = capturedAt.toString().replace(":", "-").replace(".", "-")
                    val photo = File(dir, "provena-$stamp.jpg").apply { writeBytes(jpeg) }
                    val proof = File(dir, "provena-$stamp.jpg.proof.json").apply { writeText(proofJson) }
                    lastFiles = listOf(photo, proof)
                    runOnUiThread {
                        status.text = getString(R.string.sealed, if (key.strongBox) "StrongBox" else "secure hardware") +
                            if (token != null) " " + getString(R.string.stamped) else " " + getString(R.string.not_stamped)
                        share.isEnabled = true; shutter.isEnabled = true
                    }
                } catch (e: Exception) {
                    runOnUiThread { status.text = getString(R.string.failed, e.message ?: "error"); shutter.isEnabled = true }
                }
            }

            override fun onError(e: ImageCaptureException) {
                runOnUiThread { status.text = getString(R.string.failed, e.message ?: "camera error"); shutter.isEnabled = true }
            }
        })
    }

    private fun shareLast() {
        if (lastFiles.isEmpty()) return
        val uris = ArrayList<Uri>(lastFiles.map { FileProvider.getUriForFile(this, "$packageName.files", it) })
        val send = Intent(Intent.ACTION_SEND_MULTIPLE).apply {
            type = "*/*"
            putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        startActivity(Intent.createChooser(send, getString(R.string.share)))
    }

    override fun onDestroy() { super.onDestroy(); worker.shutdown() }
}
