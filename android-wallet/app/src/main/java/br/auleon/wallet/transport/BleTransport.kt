package br.auleon.wallet.transport

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import br.auleon.wallet.core.offline.Frames
import br.auleon.wallet.core.offline.OfflineLog
import br.auleon.wallet.core.offline.Transport
import java.util.UUID

/** BLE GATT transport: AULN1 frames as characteristic writes/notifications, with CRC verified on reassembly. */
object BleTransport {
    val SERVICE_UUID: UUID = UUID.fromString("6f1c9f4e-7b9a-4c1e-9a41-0a1e0ff1ce01")
    val WRITE_UUID: UUID = UUID.fromString("6f1c9f4e-7b9a-4c1e-9a41-0a1e0ff1ce02")
    val NOTIFY_UUID: UUID = UUID.fromString("6f1c9f4e-7b9a-4c1e-9a41-0a1e0ff1ce03")
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    const val CHUNK_CHARS = 180

    fun requiredPermissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
        ) else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    fun missingPermissions(context: Context): List<String> =
        requiredPermissions().filter {
            ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
        }

    fun isSupported(context: Context): Boolean {
        val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager ?: return false
        return manager.adapter?.isEnabled == true && manager.adapter?.bluetoothLeAdvertiser != null
    }

    fun encodeFrames(payload: Any?): List<ByteArray> =
        Transport.encodePayloadFrames(payload, CHUNK_CHARS).map { it.toByteArray(Charsets.UTF_8) }
}

/** Peripheral / GATT server: advertises the service and receives frames on the write characteristic. */
@SuppressLint("MissingPermission")
class BlePeripheral(
    private val context: Context,
    private val onPayload: (String) -> Unit,
    private val onStatus: (String) -> Unit,
    private val onError: (String) -> Unit,
) {
    private val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? = manager?.adapter
    private var server: BluetoothGattServer? = null
    private var writeChar: BluetoothGattCharacteristic? = null
    private var notifyChar: BluetoothGattCharacteristic? = null
    private var connected: BluetoothDevice? = null
    private var subscribed = false
    private val assembler = Frames.FrameAssembler()
    private val handler = Handler(Looper.getMainLooper())
    private var running = false
    private var advertiseCallback: AdvertiseCallback? = null
    private val pendingPayloads = ArrayList<Any?>()

    private val serverCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                connected = device
                onStatus("BLE peer connected")
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                if (connected == device) { connected = null; subscribed = false }
                onStatus("BLE peer disconnected")
            }
        }

        override fun onDescriptorWriteRequest(device: BluetoothDevice, requestId: Int,
                                              descriptor: BluetoothGattDescriptor, preparedWrite: Boolean,
                                              responseNeeded: Boolean, offset: Int, value: ByteArray) {
            if (descriptor.uuid == BleTransport.CCCD_UUID) {
                subscribed = value.isNotEmpty() && (value[0].toInt() and 1) != 0
                if (subscribed) {
                    val queued = ArrayList(pendingPayloads)
                    pendingPayloads.clear()
                    queued.forEach { payload ->
                        handler.post { sendPayloadNow(payload) }
                    }
                }
            }
            if (responseNeeded) server?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
        }

        override fun onCharacteristicWriteRequest(device: BluetoothDevice, requestId: Int,
                                                  characteristic: BluetoothGattCharacteristic, preparedWrite: Boolean,
                                                  responseNeeded: Boolean, offset: Int, value: ByteArray) {
            if (characteristic.uuid == BleTransport.WRITE_UUID && !preparedWrite) {
                try {
                    val text = String(value, Charsets.UTF_8)
                    val res = assembler.add(text)
                    if (res.done) {
                        OfflineLog.i("ble_peripheral_complete", "have" to res.have, "total" to res.total)
                        val json = String(res.payload!!, Charsets.UTF_8)
                        assembler.reset()
                        onPayload(json)
                    } else {
                        OfflineLog.i("ble_peripheral_progress", "index" to res.index + 1,
                            "have" to res.have, "total" to res.total, "duplicate" to res.duplicate)
                        onStatus("BLE receiving ${res.have} of ${res.total} frames…" +
                            (if (res.duplicate) " (duplicate ${res.index + 1})" else ""))
                    }
                } catch (e: Exception) {
                    val reason = e.message ?: "invalid BLE frame"
                    OfflineLog.w("ble_peripheral_rejected", "reason" to reason)
                    assembler.reset()
                    onError("BLE frame rejected: $reason")
                }
            }
            if (responseNeeded) server?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
        }
    }

    fun start() {
        if (running) return
        if (BleTransport.missingPermissions(context).isNotEmpty()) {
            onError("BLE permissions missing: ${BleTransport.missingPermissions(context).joinToString()}"); return
        }
        val a = adapter
        if (a == null || !a.isEnabled) { onError("Bluetooth is off or unavailable"); return }
        val advertiser = a.bluetoothLeAdvertiser
        if (advertiser == null) { onError("BLE advertising not supported on this device"); return }
        val gattServer = manager?.openGattServer(context, serverCallback)
        if (gattServer == null) { onError("could not open GATT server"); return }
        val service = BluetoothGattService(BleTransport.SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        val w = BluetoothGattCharacteristic(BleTransport.WRITE_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE)
        val n = BluetoothGattCharacteristic(BleTransport.NOTIFY_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ)
        n.addDescriptor(BluetoothGattDescriptor(BleTransport.CCCD_UUID,
            BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE))
        service.addCharacteristic(w)
        service.addCharacteristic(n)
        gattServer.addService(service)
        server = gattServer
        writeChar = w
        notifyChar = n
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true).setTimeout(0).build()
        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(BleTransport.SERVICE_UUID))
            .setIncludeDeviceName(false).build()
        val cb = object : AdvertiseCallback() {
            override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
                onStatus("BLE advertising: waiting for peer…")
            }
            override fun onStartFailure(errorCode: Int) {
                onError("BLE advertising failed (code $errorCode)")
            }
        }
        advertiseCallback = cb
        advertiser.startAdvertising(settings, data, cb)
        running = true
    }

    /** Queues a payload; it is sent as AULN1 notification chunks once a central subscribes. */
    fun sendPayload(payload: Any?) {
        if (!running) { onError("BLE peripheral is not started"); return }
        if (connected == null || !subscribed) {
            pendingPayloads.add(payload)
            onStatus("BLE waiting for peer to connect/subscribe…")
            return
        }
        sendPayloadNow(payload)
    }

    private fun sendPayloadNow(payload: Any?) {
        val ch = notifyChar ?: return
        val frames = BleTransport.encodeFrames(payload)
        var i = 0
        fun next() {
            if (!running || i >= frames.size) return
            val deviceNow = connected ?: return
            val chunk = frames[i++]
            @Suppress("DEPRECATION")
            ch.value = chunk
            @Suppress("DEPRECATION")
            server?.notifyCharacteristicChanged(deviceNow, ch, false)
            handler.postDelayed({ next() }, 25)
        }
        next()
    }

    fun stop() {
        running = false
        handler.removeCallbacksAndMessages(null)
        try {
            val cb = advertiseCallback
            if (cb != null) adapter?.bluetoothLeAdvertiser?.stopAdvertising(cb)
        } catch (e: Exception) { /* ignore */ }
        try { server?.close() } catch (e: Exception) { /* ignore */ }
        server = null; connected = null; subscribed = false
        advertiseCallback = null; pendingPayloads.clear()
        assembler.reset()
    }
}

/** Central / GATT client: scans for the service, connects, sends frames and reassembles notifications. */
@SuppressLint("MissingPermission")
class BleCentral(
    private val context: Context,
    private val onPayload: (String) -> Unit,
    private val onStatus: (String) -> Unit,
    private val onError: (String) -> Unit,
) {
    private val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? = manager?.adapter
    private var gatt: BluetoothGatt? = null
    private var writeChar: BluetoothGattCharacteristic? = null
    private var notifyChar: BluetoothGattCharacteristic? = null
    private val assembler = Frames.FrameAssembler()
    private val writeQueue = ArrayDeque<ByteArray>()
    private var writing = false
    private var running = false
    private var ready = false
    private val pendingPayloads = ArrayList<Any?>()

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            if (!running || gatt != null) return
            onStatus("BLE device found, connecting…")
            stopScan()
            gatt = result.device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
        }
        override fun onScanFailed(errorCode: Int) {
            onError("BLE scan failed (code $errorCode)")
        }
    }

    private val gattCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                onStatus("BLE connected, discovering services…")
                g.discoverServices()
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                ready = false
                onStatus("BLE disconnected")
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
            onStatus("BLE MTU $mtu")
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            val service = g.getService(BleTransport.SERVICE_UUID)
            if (service == null) { onError("BLE service not found"); return }
            val w = service.getCharacteristic(BleTransport.WRITE_UUID)
            val n = service.getCharacteristic(BleTransport.NOTIFY_UUID)
            if (w == null || n == null) { onError("BLE characteristics not found"); return }
            writeChar = w
            notifyChar = n
            g.requestMtu(247)
            g.setCharacteristicNotification(n, true)
            val desc = n.getDescriptor(BleTransport.CCCD_UUID)
            if (desc != null) {
                @Suppress("DEPRECATION")
                desc.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                g.writeDescriptor(desc)
            }
            ready = true
            onStatus("BLE ready")
            val queued = ArrayList(pendingPayloads)
            pendingPayloads.clear()
            queued.forEach { sendPayload(it) }
        }

        override fun onDescriptorWrite(g: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            if (descriptor.uuid == BleTransport.CCCD_UUID) onStatus("BLE notifications enabled")
        }

        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicChanged(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            @Suppress("DEPRECATION")
            handleNotification(characteristic.value ?: return)
        }

        override fun onCharacteristicChanged(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
            handleNotification(value)
        }

        override fun onCharacteristicWrite(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            writing = false
            writeNext()
        }
    }

    private fun handleNotification(value: ByteArray) {
        try {
            val res = assembler.add(String(value, Charsets.UTF_8))
            if (res.done) {
                OfflineLog.i("ble_central_complete", "have" to res.have, "total" to res.total)
                val json = String(res.payload!!, Charsets.UTF_8)
                assembler.reset()
                onPayload(json)
            } else {
                OfflineLog.i("ble_central_progress", "index" to res.index + 1,
                    "have" to res.have, "total" to res.total, "duplicate" to res.duplicate)
                onStatus("BLE receiving ${res.have} of ${res.total} frames…" +
                    (if (res.duplicate) " (duplicate ${res.index + 1})" else ""))
            }
        } catch (e: Exception) {
            val reason = e.message ?: "invalid BLE frame"
            OfflineLog.w("ble_central_rejected", "reason" to reason)
            assembler.reset()
            onError("BLE frame rejected: $reason")
        }
    }

    private fun stopScan() {
        try { adapter?.bluetoothLeScanner?.stopScan(scanCallback) } catch (e: Exception) { /* ignore */ }
    }

    fun start() {
        if (running) return
        if (BleTransport.missingPermissions(context).isNotEmpty()) {
            onError("BLE permissions missing: ${BleTransport.missingPermissions(context).joinToString()}"); return
        }
        val a = adapter
        if (a == null || !a.isEnabled) { onError("Bluetooth is off or unavailable"); return }
        val scanner = a.bluetoothLeScanner
        if (scanner == null) { onError("BLE scanning not supported on this device"); return }
        val filters = listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(BleTransport.SERVICE_UUID)).build())
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        scanner.startScan(filters, settings, scanCallback)
        running = true
        onStatus("BLE scanning…")
    }

    fun sendPayload(payload: Any?) {
        if (!ready || writeChar == null) {
            pendingPayloads.add(payload)
            onStatus("BLE waiting for connection…")
            return
        }
        writeQueue.addAll(BleTransport.encodeFrames(payload))
        writeNext()
    }

    private fun writeNext() {
        if (writing || writeQueue.isEmpty()) return
        val g = gatt ?: return
        val ch = writeChar ?: return
        val next = writeQueue.removeFirst()
        writing = true
        @Suppress("DEPRECATION")
        ch.value = next
        @Suppress("DEPRECATION")
        ch.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        if (!g.writeCharacteristic(ch)) {
            writing = false
            onError("BLE write failed")
        }
    }

    fun stop() {
        running = false
        ready = false
        stopScan()
        try { gatt?.disconnect() } catch (e: Exception) { /* ignore */ }
        try { gatt?.close() } catch (e: Exception) { /* ignore */ }
        gatt = null; writeChar = null; notifyChar = null
        writeQueue.clear(); writing = false; pendingPayloads.clear()
        assembler.reset()
    }
}
