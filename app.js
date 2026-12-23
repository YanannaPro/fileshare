/**
 * 发个东西 - P2P 文件传输工具
 * 版本 v1.5.0
 * 包含：XSS 防护、断点安全的暂停/继续、分块回执与流控、OPFS 大文件流式接收、
 *       错误处理、重连机制、浏览器通知
 */

// ==========================================
// 模块1: 工具函数 (Utils)
// ==========================================
const Utils = {
  /**
   * HTML 转义，防止 XSS
   */
  escapeHtml(text) {
    const map = {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;'
    };
    return String(text ?? '').replace(/[&<>"']/g, ch => map[ch]);
  },

  /**
   * 校验来自网络的 fileId：只允许安全字符，避免注入 DOM / 存储路径
   */
  isValidFileId(id) {
    return typeof id === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(id);
  },

  /**
   * 校验设备 ID，并排除会污染普通对象原型的特殊键
   */
  isValidDeviceId(id) {
    return typeof id === 'string' &&
      /^[A-Za-z0-9_-]{1,128}$/.test(id) &&
      id !== '__proto__' && id !== 'prototype' && id !== 'constructor';
  },

  /**
   * 清洗来自对端的文件名（去掉路径分隔符和控制字符）
   */
  sanitizeFileName(name) {
    if (typeof name !== 'string') return '未命名文件';
    const cleaned = name
      .replace(/[\\/]/g, '_')
      .replace(/[\u0000-\u001f\u007f]/g, '')
      .trim();
    return cleaned ? cleaned.slice(0, 255) : '未命名文件';
  },

  /**
   * 格式化文件大小
   */
  formatFileSize(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  },

  /**
   * 获取文件图标
   */
  getFileIcon(filename) {
    const ext = filename.split('.').pop().toLowerCase();
    const icons = {
      pdf: '📄', doc: '📝', docx: '📝', txt: '📃',
      jpg: '🖼️', jpeg: '🖼️', png: '🖼️', gif: '🖼️', svg: '🖼️', webp: '🖼️',
      mp4: '🎥', avi: '🎥', mov: '🎥', mkv: '🎥', webm: '🎥',
      mp3: '🎵', wav: '🎵', flac: '🎵', aac: '🎵',
      zip: '📦', rar: '📦', '7z': '📦', tar: '📦', gz: '📦',
      js: '💻', ts: '💻', html: '💻', css: '💻', py: '💻', java: '💻',
      json: '📋', xml: '📋', csv: '📊', xlsx: '📊', xls: '📊'
    };
    return icons[ext] || '📁';
  },

  /**
   * 生成唯一 ID
   */
  generateId() {
    return Date.now().toString(36) + Math.random().toString(36).substr(2);
  },

  /**
   * 延迟函数
   */
  delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
};

// ==========================================
// 模块2: 通知管理器 (NotificationManager)
// ==========================================
class NotificationManager {
  constructor() {
    this.permission = 'default';
    this.init();
  }

  init() {
    if ('Notification' in window) {
      this.permission = Notification.permission;
    }
  }

  async requestPermission() {
    if (!('Notification' in window)) {
      return false;
    }
    if (this.permission === 'granted') {
      return true;
    }
    this.permission = await Notification.requestPermission();
    return this.permission === 'granted';
  }

  show(title, options = {}) {
    if (!('Notification' in window) || this.permission !== 'granted') {
      return;
    }
    if (document.visibilityState === 'visible') {
      return; // 页面可见时不显示通知
    }
    new Notification(title, options);
  }
}

// ==========================================
// 模块3: 文件传输管理器 (FileTransferManager)
// ==========================================
class FileTransferManager {
  constructor(app) {
    this.app = app;
    this.transfers = new Map(); // 活跃的传输任务
    this.CHUNK_SIZE = 256 * 1024; // 256KB：减少分块/回执/写盘次数，降低 PeerJS 小包开销
    // 无 OPFS 时走内存 Blob 回退，保留 1GB 上限；支持 OPFS 时按磁盘流式接收
    this.MAX_MEMORY_SIZE = 1024 * 1024 * 1024;
    this.MAX_STREAM_FILE_SIZE = 32 * 1024 * 1024 * 1024;
    this.WINDOW_BYTES = 12 * 1024 * 1024; // 每个接收方最多 12MB 未确认
    this.ACK_INTERVAL = 8; // 接收方每写入 8 块（2MB）回执一次
    this.BUFFER_HIGH_WATER = 12 * 1024 * 1024; // dataChannel.bufferedAmount 高水位
    this.BUFFER_LOW_WATER = 6 * 1024 * 1024; // 降到低水位后再继续发送
    this.READY_TIMEOUT = 15000;
    this.ACK_TIMEOUT = 60000;
    this.DONE_TIMEOUT = 120000;
    this.CLEANUP_DELAY = 2000;
    this.OPFS_DIR = 'fileshare-receive';
    this.opfsDirPromise = null;
    this.reservedFileIds = new Set();
  }

  // ---------- 基础工具 ----------

  getConnection(peerId) {
    return this.app.connectionManager.connections.find(c => c.peer === peerId && c.open) || null;
  }

  sendToPeer(peerId, data) {
    const conn = this.getConnection(peerId);
    return this.sendOnConnection(conn, data);
  }

  sendOnConnection(conn, data) {
    if (!conn || conn.open === false) return false;
    try {
      conn.send(data);
      return true;
    } catch (error) {
      console.warn('Failed to send message:', error);
      return false;
    }
  }

  reasonText(reason) {
    const messages = {
      'too-large': '文件超过接收上限',
      'no-space': '对方存储空间不足',
      'invalid': '文件信息无效',
      'duplicate': '重复的文件传输请求',
      'write-failed': '写入磁盘失败',
      'incomplete': '文件传输不完整',
      'save-failed': '保存文件失败',
      'disconnected': '对方已断开连接',
      'cancelled': '对方取消了接收',
      'timeout': '等待对方响应超时'
    };
    return messages[reason] || reason || '传输失败';
  }

  clearSendTimers(task) {
    if (task.readyTimer) {
      clearTimeout(task.readyTimer);
      task.readyTimer = null;
    }
    if (task.doneTimer) {
      clearTimeout(task.doneTimer);
      task.doneTimer = null;
    }
  }

  // ---------- 任务创建 ----------

  /**
   * 创建发送任务
   */
  createSendTask(file, targets) {
    const fileId = Utils.generateId();
    const totalChunks = Math.ceil(file.size / this.CHUNK_SIZE);

    const task = {
      direction: 'send',
      fileId,
      file,
      fileName: file.name,
      fileSize: file.size,
      totalChunks,
      chunkSize: this.CHUNK_SIZE,
      currentChunk: 0,
      // 拷贝一份目标集合：外部清空/切换目标不能影响已经开始的传输
      targets: targets ? new Set(targets) : null,
      status: 'pending', // pending, waiting, sending, paused, finalizing, completed, cancelled, error
      progress: 0,
      sentBytes: 0,
      startTime: Date.now(),
      lastProgressTime: Date.now(),
      lastTransferAt: Date.now(),
      generation: 0,
      runningGeneration: -1,
      recipients: new Map(), // peerId -> { state, acked, reason }
      readyTimer: null,
      doneTimer: null,
      lastUiAt: 0
    };

    this.transfers.set(fileId, task);
    return task;
  }

  /**
   * 创建接收任务
   */
  createReceiveTask(fileId, fileName, fileSize, totalChunks, senderName, chunkSize = this.CHUNK_SIZE) {
    const task = {
      direction: 'receive',
      fileId,
      fileName,
      fileSize,
      totalChunks,
      chunkSize,
      currentChunk: 0,
      chunks: null,
      status: 'receiving',
      progress: 0,
      receivedBytes: 0,
      senderName,
      startTime: Date.now(),
      conn: null,
      sink: null,
      writeChain: Promise.resolve(),
      writeError: null,
      writtenChunks: 0,
      lastAckSent: 0,
      lastUiAt: 0
    };

    this.transfers.set(fileId, task);
    return task;
  }

  // ---------- 发送端 ----------

  resolveRecipients(task) {
    let ids;
    if (task.targets) {
      ids = Array.from(task.targets);
    } else {
      ids = Object.keys(this.app.devices).filter(id => id !== this.app.peerId);
    }
    return ids.filter(id => !!this.getConnection(id));
  }

  /**
   * 原生 DataChannel 单条消息有大小上限（Chrome 256KB、Safari 约 64KB）。
   * 有 sctp.maxMessageSize 时按它收缩分块，避免 256KB 原生块超限。
   */
  chooseChunkSize(recipientIds) {
    let chunkSize = this.CHUNK_SIZE;
    for (const peerId of recipientIds) {
      const conn = this.getConnection(peerId);
      if (!conn) continue;
      const pc = conn.peerConnection ||
        (conn._negotiator && conn._negotiator.peerConnection);
      const max = pc && pc.sctp && typeof pc.sctp.maxMessageSize === 'number'
        ? pc.sctp.maxMessageSize
        : 0;
      if (max > 0) {
        chunkSize = Math.min(chunkSize, Math.max(16 * 1024, max - 1024));
      }
    }
    return chunkSize;
  }

  /**
   * 开始/继续发送。先等待接收方 file-ready，收到确认后再发送分块。
   */
  async startSend(fileId) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send') return;

    if (task.status === 'paused') {
      task.status = 'sending';
      task.generation++;
      task.lastTransferAt = Date.now();
      this.app.updateProgress(fileId, task.progress, task.sentBytes, '发送中...');
      this.sendChunks(fileId);
      return;
    }
    if (task.status !== 'pending') return;

    const recipientIds = this.resolveRecipients(task);
    if (recipientIds.length === 0) {
      this.failSend(task, '没有可用的接收设备');
      return;
    }

    task.chunkSize = this.chooseChunkSize(recipientIds);
    task.totalChunks = Math.ceil(task.fileSize / task.chunkSize);

    task.status = 'waiting';
    for (const peerId of recipientIds) {
      task.recipients.set(peerId, { state: 'waiting', acked: 0, reason: null, bufferBlocked: false });
    }
    task.lastTransferAt = Date.now();

    this.app.addProgressItem(task);
    this.app.updateProgress(fileId, 0, 0, '等待接收方确认...');

    const meta = {
      type: 'file-meta',
      fileId: task.fileId,
      fileName: task.fileName,
      fileSize: task.fileSize,
      totalChunks: task.totalChunks,
      chunkSize: task.chunkSize,
      senderName: this.app.nickname || '匿名'
    };

    for (const peerId of recipientIds) {
      if (!this.sendToPeer(peerId, meta)) {
        this.markRecipientFailed(task, peerId, 'disconnected');
      }
    }

    task.readyTimer = setTimeout(() => this.handleReadyTimeout(fileId), this.READY_TIMEOUT);
    this.settleSend(task);
  }

  markRecipientFailed(task, peerId, reason) {
    const recipient = task.recipients.get(peerId);
    if (!recipient || recipient.state === 'done' || recipient.state === 'failed') return;
    recipient.state = 'failed';
    recipient.reason = reason;
    task.lastError = reason;
  }

  getActiveRecipientIds(task) {
    const ids = [];
    for (const [peerId, recipient] of task.recipients) {
      if (recipient.state === 'active') ids.push(peerId);
    }
    return ids;
  }

  /**
   * 根据各接收方状态推进发送握手/收尾。
   */
  settleSend(task) {
    if (!task || task.direction !== 'send') return;
    if (['completed', 'error', 'cancelled'].includes(task.status)) return;

    let waiting = 0;
    let active = 0;
    let done = 0;
    for (const recipient of task.recipients.values()) {
      if (recipient.state === 'waiting') waiting++;
      else if (recipient.state === 'active') active++;
      else if (recipient.state === 'done') done++;
    }

    if (waiting > 0) return;

    if (active === 0) {
      if (done > 0) this.completeSend(task);
      else this.failSend(task, task.lastError || '接收方未接受传输');
      return;
    }

    if (task.status === 'waiting') {
      clearTimeout(task.readyTimer);
      task.readyTimer = null;
      task.status = 'sending';
      task.generation++;
      task.lastTransferAt = Date.now();
      this.app.updateProgress(task.fileId, task.progress, task.sentBytes, '发送中...');
      this.sendChunks(task.fileId);
    }
  }

  handleReady(fileId, peerId) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send') return;
    const recipient = task.recipients.get(peerId);
    if (!recipient || recipient.state !== 'waiting') return;

    recipient.state = 'active';
    recipient.acked = 0;
    task.lastTransferAt = Date.now();
    this.settleSend(task);
  }

  handleReadyTimeout(fileId) {
    const task = this.transfers.get(fileId);
    if (!task || task.status !== 'waiting') return;
    for (const [peerId, recipient] of task.recipients) {
      if (recipient.state === 'waiting') this.markRecipientFailed(task, peerId, 'timeout');
    }
    this.settleSend(task);
  }

  handleAck(fileId, peerId, receivedChunks) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send') return;
    const recipient = task.recipients.get(peerId);
    if (!recipient) return;
    if (!Number.isSafeInteger(receivedChunks) || receivedChunks < 0 || receivedChunks > task.totalChunks) return;

    if (receivedChunks > recipient.acked) {
      recipient.acked = receivedChunks;
      task.lastTransferAt = Date.now();
    }
  }

  handleRejected(fileId, peerId, data) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send') return;
    const recipient = task.recipients.get(peerId);
    if (!recipient || recipient.state === 'failed' || recipient.state === 'done') return;

    const reason = typeof data.reason === 'string' ? data.reason : 'unknown';
    this.markRecipientFailed(task, peerId, reason);

    const limitText = Number.isSafeInteger(data.limit)
      ? `（上限 ${Utils.formatFileSize(data.limit)}）`
      : '';
    this.app.showToast(
      `对方拒绝接收 ${task.fileName}：${this.reasonText(reason)}${limitText}`,
      'error'
    );
    this.settleSend(task);
  }

  handleDelivered(fileId, peerId) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send') return;
    const recipient = task.recipients.get(peerId);
    if (!recipient || recipient.state === 'done' || recipient.state === 'failed') return;

    recipient.state = 'done';
    task.lastTransferAt = Date.now();
    this.settleSend(task);
  }

  handleFailed(fileId, peerId, reason) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send') return;
    if (!task.recipients.has(peerId)) return;

    this.markRecipientFailed(task, peerId, reason || 'save-failed');
    this.app.showToast(`接收方保存失败：${this.reasonText(reason || 'save-failed')}`, 'error');
    this.settleSend(task);
  }

  handleDoneTimeout(fileId) {
    const task = this.transfers.get(fileId);
    if (!task || task.status !== 'finalizing') return;
    for (const [peerId, recipient] of task.recipients) {
      if (recipient.state === 'active') this.markRecipientFailed(task, peerId, 'timeout');
    }
    this.settleSend(task);
  }

  /**
   * 接收方主动取消：只移除这个接收方，广播场景下其他接收方继续。
   */
  handleCancelled(fileId, peerId) {
    const task = this.transfers.get(fileId);
    if (!task) return;

    if (task.direction === 'receive') {
      if (task.conn && task.conn.peer !== peerId) return;
      this.cancelReceive(fileId);
      this.app.showToast(`发送方取消了: ${task.fileName}`, 'error');
      return;
    }

    const recipient = task.recipients.get(peerId);
    if (!recipient || recipient.state === 'done' || recipient.state === 'failed') return;
    this.markRecipientFailed(task, peerId, 'cancelled');
    this.app.showToast(`对方取消了接收: ${task.fileName}`, 'error');
    this.settleSend(task);
  }

  updateSendProgress(task) {
    const now = Date.now();
    if (task.currentChunk !== task.totalChunks && now - task.lastUiAt < 80) return;
    task.lastUiAt = now;
    this.app.updateProgress(task.fileId, task.progress, task.sentBytes);
  }

  /**
   * 等待发送窗口：窗口按“接收方已回执的分块数”计算，
   * 同时用 dataChannel.bufferedAmount 做高低水位背压。
   */
  async waitForSendWindow(task, generation) {
    while (task.status === 'sending' && task.generation === generation) {
      let activeIds = this.getActiveRecipientIds(task);
      if (activeIds.length === 0) {
        this.settleSend(task);
        return false;
      }

      const windowChunks = Math.max(1, Math.ceil(this.WINDOW_BYTES / task.chunkSize));
      let blocked = false;
      for (const peerId of activeIds) {
        const conn = this.getConnection(peerId);
        if (!conn) {
          this.markRecipientFailed(task, peerId, 'disconnected');
          blocked = true;
          continue;
        }
        const recipient = task.recipients.get(peerId);
        if (task.currentChunk >= recipient.acked + windowChunks) blocked = true;

        const dataChannel = conn.dataChannel;
        const buffered = dataChannel && typeof dataChannel.bufferedAmount === 'number'
          ? dataChannel.bufferedAmount
          : 0;
        if (recipient.bufferBlocked) {
          if (buffered <= this.BUFFER_LOW_WATER) recipient.bufferBlocked = false;
          else blocked = true;
        } else if (buffered > this.BUFFER_HIGH_WATER) {
          recipient.bufferBlocked = true;
          blocked = true;
        }
      }

      if (this.getActiveRecipientIds(task).length === 0) {
        this.settleSend(task);
        return false;
      }
      if (!blocked) return true;

      if (Date.now() - task.lastTransferAt > this.ACK_TIMEOUT) {
        for (const peerId of this.getActiveRecipientIds(task)) {
          this.markRecipientFailed(task, peerId, 'timeout');
        }
        this.settleSend(task);
        return false;
      }
      await Utils.delay(10);
    }
    return false;
  }

  /**
   * 发送文件块。generation 用来让“暂停前”的旧循环在恢复后立即失效，避免重复发送。
   */
  async sendChunks(fileId) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send' || task.status !== 'sending') return;
    if (task.runningGeneration === task.generation) return;
    task.runningGeneration = task.generation;
    const generation = task.generation;

    try {
      while (task.currentChunk < task.totalChunks) {
        if (task.status !== 'sending' || task.generation !== generation) return;

        const canSend = await this.waitForSendWindow(task, generation);
        if (!canSend) return;

        const chunkIndex = task.currentChunk;
        const blob = task.file.slice(
          chunkIndex * task.chunkSize,
          Math.min((chunkIndex + 1) * task.chunkSize, task.fileSize)
        );
        const arrayBuffer = await blob.arrayBuffer();

        if (task.status !== 'sending' || task.generation !== generation) return;

        const activeIds = this.getActiveRecipientIds(task);
        if (activeIds.length === 0) {
          this.settleSend(task);
          return;
        }

        const message = {
          type: 'file-chunk',
          fileId: task.fileId,
          chunk: arrayBuffer,
          chunkIndex,
          totalChunks: task.totalChunks
        };

        let delivered = 0;
        for (const peerId of activeIds) {
          if (this.sendToPeer(peerId, message)) delivered++;
          else this.markRecipientFailed(task, peerId, 'disconnected');
        }
        if (delivered === 0) {
          this.settleSend(task);
          return;
        }

        task.currentChunk++;
        task.sentBytes = Math.min(task.currentChunk * task.chunkSize, task.fileSize);
        task.progress = Math.round((task.currentChunk / task.totalChunks) * 100);
        task.lastTransferAt = Date.now();
        this.updateSendProgress(task);

        // 给浏览器 UI 和执行接收端消息的机会
        await Utils.delay(0);
      }

      if (task.status !== 'sending' || task.generation !== generation) return;

      task.status = 'finalizing';
      task.lastTransferAt = Date.now();
      this.app.updateProgress(task.fileId, task.progress, task.sentBytes, '等待对方保存...');

      for (const peerId of this.getActiveRecipientIds(task)) {
        if (!this.sendToPeer(peerId, { type: 'file-complete', fileId: task.fileId, fileSize: task.fileSize })) {
          this.markRecipientFailed(task, peerId, 'disconnected');
        }
      }

      task.doneTimer = setTimeout(() => this.handleDoneTimeout(fileId), this.DONE_TIMEOUT);
      this.settleSend(task);
    } catch (error) {
      console.error('Send file failed:', error);
      this.failSend(task, '发送过程出错');
    }
  }

  /**
   * 暂停传输
   */
  pauseTransfer(fileId) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send' || task.status !== 'sending') return;

    task.status = 'paused';
    task.generation++; // 使正在 await 的旧循环失效
    this.app.updateProgress(fileId, task.progress, task.sentBytes, '已暂停');
    this.app.showToast('传输已暂停', 'success');
  }

  /**
   * 继续传输
   */
  resumeTransfer(fileId) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'send' || task.status !== 'paused') return;

    task.status = 'sending';
    task.generation++;
    task.lastTransferAt = Date.now();
    this.app.updateProgress(fileId, task.progress, task.sentBytes, '发送中...');
    this.sendChunks(fileId);
    this.app.showToast('传输已继续', 'success');
  }

  completeSend(task) {
    if (task.status === 'completed') return;
    this.clearSendTimers(task);
    task.status = 'completed';
    task.progress = 100;
    task.sentBytes = task.fileSize;

    let failedCount = 0;
    for (const recipient of task.recipients.values()) {
      if (recipient.state === 'failed') failedCount++;
    }

    const statusText = failedCount > 0 ? '已完成（部分设备未接收）' : '已完成';
    this.app.updateProgress(task.fileId, 100, task.fileSize, statusText);
    this.app.addToHistory('sent', task.fileName, task.fileSize);
    this.app.showToast(
      failedCount > 0
        ? `已发送: ${task.fileName}（${failedCount} 个设备未接收）`
        : `已发送: ${task.fileName}`,
      'success'
    );
    this.app.notificationManager.show('文件发送成功', {
      body: `${task.fileName} (${Utils.formatFileSize(task.fileSize)})`
    });
    setTimeout(() => this.cleanupTask(task.fileId), this.CLEANUP_DELAY);
  }

  failSend(task, reason) {
    if (['completed', 'error', 'cancelled'].includes(task.status)) return;
    this.clearSendTimers(task);
    task.status = 'error';
    task.generation++;
    const message = this.reasonText(reason);

    for (const [peerId, recipient] of task.recipients) {
      if (recipient.state === 'waiting' || recipient.state === 'active') {
        this.sendToPeer(peerId, {
          type: 'file-cancelled',
          fileId: task.fileId,
          fileName: task.fileName
        });
      }
    }

    this.app.updateProgress(task.fileId, task.progress, task.sentBytes, `发送失败：${message}`);
    this.app.showToast(`发送失败: ${task.fileName}（${message}）`, 'error');
    setTimeout(() => this.cleanupTask(task.fileId), this.CLEANUP_DELAY);
  }

  // ---------- 接收端 ----------

  async getOpfsDir() {
    if (typeof navigator === 'undefined' || !navigator.storage ||
        typeof navigator.storage.getDirectory !== 'function') {
      return null;
    }
    if (!this.opfsDirPromise) {
      this.opfsDirPromise = navigator.storage.getDirectory()
        .then(root => root.getDirectoryHandle(this.OPFS_DIR, { create: true }))
        .catch(error => {
          console.warn('OPFS unavailable, fall back to memory:', error);
          this.opfsDirPromise = null;
          return null;
        });
    }
    return this.opfsDirPromise;
  }

  rejectMeta(conn, fileId, fileName, reason, extra = {}) {
    const safeName = Utils.sanitizeFileName(fileName);
    this.sendOnConnection(conn, {
      type: 'file-rejected',
      fileId,
      fileName: safeName,
      reason,
      ...extra
    });
    this.app.showToast(`拒绝接收 ${safeName}：${this.reasonText(reason)}`, 'error');
  }

  async attachOpfsSink(task, dir) {
    const name = 'recv-' + task.fileId + '.part';
    let handle = null;
    try {
      handle = await dir.getFileHandle(name, { create: true });
      const writable = await handle.createWritable({ keepExistingData: false });
      task.sink = { type: 'opfs', dir, handle, writable, fileName: name };
      return true;
    } catch (error) {
      console.warn('OPFS sink setup failed:', error);
      if (handle) {
        try { await dir.removeEntry(name); } catch (e) { /* 忽略清理失败 */ }
      }
      task.sink = null;
      return false;
    }
  }

  /**
   * 收到 file-meta：校验、准备落盘、回 file-ready 后才允许发送方发块。
   * 支持 OPFS 时大文件直接流式写磁盘，不再累积在内存 Blob 数组里。
   */
  async handleFileMeta(data, conn) {
    const fileId = data.fileId;
    if (!Utils.isValidFileId(fileId)) return;

    if (this.transfers.has(fileId) || this.reservedFileIds.has(fileId)) {
      this.rejectMeta(conn, fileId, data.fileName, 'duplicate');
      return;
    }
    this.reservedFileIds.add(fileId);

    try {
      const chunkSize = data.chunkSize === undefined ? this.CHUNK_SIZE : data.chunkSize;
      const invalid = !Number.isSafeInteger(data.fileSize) || data.fileSize < 0 ||
        !Number.isSafeInteger(data.totalChunks) ||
        !Number.isSafeInteger(chunkSize) || chunkSize <= 0 || chunkSize > 4 * 1024 * 1024 ||
        data.totalChunks !== Math.ceil(data.fileSize / chunkSize);
      if (invalid) {
        this.rejectMeta(conn, fileId, data.fileName, 'invalid');
        return;
      }

      const dir = await this.getOpfsDir();
      const useOpfs = !!dir;
      const maxSize = useOpfs ? this.MAX_STREAM_FILE_SIZE : this.MAX_MEMORY_SIZE;
      if (data.fileSize > maxSize) {
        this.rejectMeta(conn, fileId, data.fileName, 'too-large', { limit: maxSize });
        return;
      }

      if (useOpfs && typeof navigator.storage.estimate === 'function') {
        try {
          const estimate = await navigator.storage.estimate();
          if (typeof estimate.quota === 'number' && typeof estimate.usage === 'number') {
            const remaining = Math.max(0, estimate.quota - estimate.usage);
            if (data.fileSize > remaining * 0.9) {
              this.rejectMeta(conn, fileId, data.fileName, 'no-space', { limit: remaining });
              return;
            }
          }
        } catch (error) {
          console.warn('storage.estimate failed:', error);
        }
      }

      if (this.transfers.has(fileId)) {
        this.rejectMeta(conn, fileId, data.fileName, 'duplicate');
        return;
      }

      const fileName = Utils.sanitizeFileName(data.fileName);
      const senderName = typeof data.senderName === 'string' ? data.senderName.slice(0, 40) : '匿名';
      const task = this.createReceiveTask(
        fileId, fileName, data.fileSize, data.totalChunks, senderName, chunkSize
      );
      task.conn = conn;

      let attached = false;
      if (useOpfs) attached = await this.attachOpfsSink(task, dir);
      if (!attached) {
        if (data.fileSize > this.MAX_MEMORY_SIZE) {
          this.cleanupTask(fileId);
          this.rejectMeta(conn, fileId, fileName, 'no-space');
          return;
        }
        task.sink = { type: 'memory' };
        task.chunks = [];
      }

      this.app.ui.addProgressItem(task);
      this.app.updateProgress(fileId, 0, 0, '接收中...');
      this.sendOnConnection(conn, { type: 'file-ready', fileId });
    } finally {
      this.reservedFileIds.delete(fileId);
    }
  }

  maybeSendReceiveAck(task) {
    if (task.status !== 'receiving') return;
    if (task.writtenChunks - task.lastAckSent < this.ACK_INTERVAL) return;
    task.lastAckSent = task.writtenChunks;
    this.sendOnConnection(task.conn, {
      type: 'file-ack',
      fileId: task.fileId,
      receivedChunks: task.writtenChunks
    });
  }

  updateReceiveProgress(task) {
    const now = Date.now();
    if (task.currentChunk !== task.totalChunks && now - task.lastUiAt < 80) return;
    task.lastUiAt = now;
    this.app.updateProgress(task.fileId, task.progress, task.receivedBytes);
  }

  /**
   * 处理接收到的文件块：顺序、大小校验后写入 OPFS 或内存 Blob。
   */
  handleChunk(fileId, chunk, chunkIndex, totalChunks, peerId = null) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'receive' || task.status !== 'receiving') return;
    if (peerId && task.conn && task.conn.peer !== peerId) return; // 分块必须来自建立传输的那个对端

    if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0 ||
        !Number.isSafeInteger(totalChunks) || totalChunks !== task.totalChunks) {
      this.failReceive(task, 'invalid');
      return;
    }
    if (chunkIndex < task.currentChunk) return; // 重复块，直接忽略
    if (chunkIndex !== task.currentChunk) {
      this.failReceive(task, 'incomplete');
      return;
    }

    const isBlob = typeof Blob !== 'undefined' && chunk instanceof Blob;
    const isBuffer = chunk instanceof ArrayBuffer || ArrayBuffer.isView(chunk);
    if (!isBlob && !isBuffer) {
      this.failReceive(task, 'invalid');
      return;
    }
    const chunkBytes = isBlob ? chunk.size : chunk.byteLength;

    const expectedSize = chunkIndex === task.totalChunks - 1
      ? task.fileSize - chunkIndex * task.chunkSize
      : task.chunkSize;
    if (chunkBytes !== expectedSize) {
      this.failReceive(task, 'invalid');
      return;
    }

    const index = chunkIndex;
    task.currentChunk = index + 1;
    task.receivedBytes += chunkBytes;
    task.progress = Math.round((task.currentChunk / task.totalChunks) * 100);
    this.updateReceiveProgress(task);

    if (task.sink && task.sink.type === 'opfs') {
      const writable = task.sink.writable;
      task.writeChain = task.writeChain
        .then(async () => {
          if (task.writeError) return;
          try {
            // 原生二进制可直接交给 OPFS，不再先包一层 Blob 复制
            await writable.write(chunk);
          } catch (error) {
            task.writeError = error;
            this.failReceive(task, 'write-failed');
            return;
          }
          task.writtenChunks++;
          this.maybeSendReceiveAck(task);
        })
        .catch(error => {
          task.writeError = task.writeError || error;
          this.failReceive(task, 'write-failed');
        });
    } else {
      if (!task.chunks) task.chunks = [];
      task.chunks[index] = isBlob ? chunk : new Blob([chunk]);
      task.writtenChunks++;
      this.maybeSendReceiveAck(task);
    }
  }

  /**
   * 完成文件接收：等待写入链、关闭 writer、校验大小、通知发送方。
   */
  async completeReceive(fileId, peerId = null) {
    const task = this.transfers.get(fileId);
    if (!task || task.direction !== 'receive' || task.status !== 'receiving') return;
    if (peerId && task.conn && task.conn.peer !== peerId) return;

    try {
      await task.writeChain;
      if (task.writeError) throw task.writeError;
      if (task.currentChunk !== task.totalChunks) {
        await this.failReceive(task, 'incomplete');
        return;
      }

      let receivedBlob;
      if (task.sink && task.sink.type === 'opfs') {
        await task.sink.writable.close();
        receivedBlob = await task.sink.handle.getFile();
        if (receivedBlob.size !== task.fileSize) throw new Error('接收文件大小不一致');
        task.sink = null; // 已完成的文件保留在 OPFS，直到页面关闭（File 快照可正常下载）
      } else {
        receivedBlob = new Blob(task.chunks);
        if (receivedBlob.size !== task.fileSize) throw new Error('接收文件大小不一致');
        task.chunks = [];
      }

      task.status = 'completed';
      task.progress = 100;
      task.receivedBytes = task.fileSize;

      this.sendOnConnection(task.conn, { type: 'file-received', fileId });
      this.app.addReceivedFile(task.fileName, task.fileSize, receivedBlob);
      this.app.addToHistory('received', task.fileName, task.fileSize);
      this.app.updateProgress(fileId, 100, task.fileSize, '已完成');
      this.app.showToast(`已接收: ${task.fileName}`, 'success');
      this.app.notificationManager.show('收到新文件', {
        body: `${task.senderName} 发送了 ${task.fileName}`
      });

      setTimeout(() => this.cleanupTask(fileId), this.CLEANUP_DELAY);
    } catch (error) {
      console.error('Complete receive failed:', error);
      const reason = error && error.name === 'QuotaExceededError' ? 'no-space' : 'save-failed';
      await this.failReceive(task, reason);
    }
  }

  async cleanupSink(task) {
    const sink = task.sink;
    if (!sink) return;
    task.sink = null;

    if (sink.type === 'opfs') {
      try { await sink.writable.abort(); } catch (error) { /* 已关闭或已失效 */ }
      try { await sink.dir.removeEntry(sink.fileName); } catch (error) { /* 可能不存在 */ }
    }
  }

  async failReceive(task, reason) {
    if (!task || task.direction !== 'receive' || task.status !== 'receiving') return;
    task.status = 'error';
    task.generation = (task.generation || 0) + 1;
    this.sendOnConnection(task.conn, {
      type: 'file-failed',
      fileId: task.fileId,
      reason
    });
    this.app.updateProgress(task.fileId, task.progress, task.receivedBytes, `接收失败：${this.reasonText(reason)}`);
    this.app.showToast(`接收失败: ${task.fileName}（${this.reasonText(reason)}）`, 'error');
    await this.cleanupSink(task);
    task.chunks = [];
    setTimeout(() => this.cleanupTask(task.fileId), this.CLEANUP_DELAY);
  }

  /**
   * 发送端或接收端连接断开时的清理
   */
  handlePeerDisconnected(peerId) {
    for (const task of Array.from(this.transfers.values())) {
      if (task.direction === 'send') {
        const recipient = task.recipients.get(peerId);
        if (recipient && (recipient.state === 'waiting' || recipient.state === 'active')) {
          this.markRecipientFailed(task, peerId, 'disconnected');
          this.settleSend(task);
        }
      } else if (task.direction === 'receive' && task.conn &&
                 task.conn.peer === peerId && task.status === 'receiving') {
        this.failReceive(task, 'disconnected');
      }
    }
  }

  /**
   * 发送端取消传输（也用于接收端点击取消）
   */
  cancelTransfer(fileId) {
    const task = this.transfers.get(fileId);
    if (!task) return;

    const isReceive = task.direction === 'receive';
    task.status = 'cancelled';
    task.generation = (task.generation || 0) + 1;
    this.clearSendTimers(task);

    if (isReceive) {
      this.sendOnConnection(task.conn, {
        type: 'file-cancelled',
        fileId,
        fileName: task.fileName
      });
    } else {
      for (const [peerId, recipient] of task.recipients) {
        if (recipient.state === 'waiting' || recipient.state === 'active') {
          this.sendToPeer(peerId, {
            type: 'file-cancelled',
            fileId,
            fileName: task.fileName
          });
        }
      }
    }

    if (task.sink) this.cleanupSink(task);
    task.chunks = [];
    task.file = null;

    const progressItem = document.getElementById('progress-item-' + fileId);
    if (progressItem) progressItem.remove();

    this.cleanupTask(fileId);
    this.app.showToast(isReceive ? '已取消接收' : '已取消发送', 'error');
  }

  /**
   * 发送方取消后，接收端清理本地任务
   */
  cancelReceive(fileId) {
    const task = this.transfers.get(fileId);
    if (!task) return;

    task.status = 'cancelled';
    if (task.sink) this.cleanupSink(task);
    task.chunks = [];

    const progressItem = document.getElementById('progress-item-' + fileId);
    if (progressItem) progressItem.remove();

    this.cleanupTask(fileId);
  }

  /**
   * 清理任务，释放内存
   */
  cleanupTask(fileId) {
    const task = this.transfers.get(fileId);
    if (!task) return;

    if (task.sink) this.cleanupSink(task);
    this.clearSendTimers(task);
    if (task.chunks) task.chunks = [];
    if (task.file) task.file = null;
    this.transfers.delete(fileId);
  }

  /**
   * 清理所有任务
   */
  cleanupAll() {
    for (const fileId of Array.from(this.transfers.keys())) {
      this.cleanupTask(fileId);
    }
  }
}

// ==========================================
// 模块4: 连接管理器 (ConnectionManager)
// ==========================================
class ConnectionManager {
  constructor(app) {
    this.app = app;
    this.peer = null;
    this.connections = [];
    this.heartbeatInterval = null;
    this.reconnectAttempts = 0;
    this.maxReconnectAttempts = 5;
    this.reconnectDelay = 2000;
    this.isReconnecting = false;
    this.pendingPeer = null;
  }

  /**
   * ICE 服务器配置（STUN + TURN）
   * 用于 NAT 穿透，确保 P2P 连接在各种网络环境下都能工作
   */
  get iceServers() {
    return [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' },
      { urls: 'stun:stun2.l.google.com:19302' },
      { urls: 'stun:stun3.l.google.com:19302' },
      { urls: 'stun:stun4.l.google.com:19302' },
      {
        urls: 'turn:turn.anyfirewall.com:443?transport=tcp',
        username: 'webrtc',
        credential: 'webrtc'
      }
    ];
  }

  /**
   * PeerJS 信令服务器配置
   * 使用官方默认信令服务器，同时配置 ICE 服务器用于 NAT 穿透
   */
  get peerConfig() {
    return {
      debug: 1,
      config: {
        iceServers: this.iceServers,
        iceTransportPolicy: 'all',
        sdpSemantics: 'unified-plan'
      }
    };
  }

  /**
   * 初始化 Peer 连接
   */
  initPeer(customId = null) {
    return new Promise((resolve, reject) => {
      // 先置空引用再 destroy，避免旧实例的 disconnected/close 事件触发新的重连
      const oldPeer = this.peer;
      const oldPending = this.pendingPeer;
      this.peer = null;
      this.pendingPeer = null;
      if (oldPeer) oldPeer.destroy();
      if (oldPending) oldPending.destroy();

      const peer = new Peer(customId, this.peerConfig);
      this.pendingPeer = peer;
      let settled = false;
      let timeoutId = null;

      const clearPendingTimer = () => {
        if (timeoutId) {
          clearTimeout(timeoutId);
          timeoutId = null;
        }
      };

      peer.on('open', (id) => {
        if (this.pendingPeer !== peer) return;
        clearPendingTimer();
        settled = true;
        this.peer = peer;
        this.pendingPeer = null;
        this.app.peerId = id;
        this.reconnectAttempts = 0;
        this.startHeartbeat();
        resolve(id);
      });

      peer.on('connection', (conn) => {
        if (this.peer === peer) {
          this.handleNewConnection(conn);
        }
      });

      peer.on('error', (err) => {
        console.error('Peer error:', err);

        // 已建立后的 peer 错误交给统一错误处理（网络类错误会触发重连）
        if (this.peer === peer) {
          this.handlePeerError(err);
          return;
        }
        if (this.pendingPeer !== peer || settled) return;

        const fatalTypes = ['unavailable-id', 'invalid-id', 'fatal-id-collision', 'invalid-key'];
        if (fatalTypes.includes(err.type)) {
          clearPendingTimer();
          settled = true;
          this.pendingPeer = null;
          reject(err);
        } else if (err.type === 'peer-unavailable') {
          clearPendingTimer();
          settled = true;
          this.pendingPeer = null;
          reject(new Error('房间不存在或对方已离线'));
        } else {
          console.warn('Peer init error (will retry via caller):', err.type);
        }
      });

      peer.on('disconnected', () => {
        if (this.peer !== peer) return;
        console.log('Peer disconnected');
        this.handleDisconnect();
      });

      peer.on('close', () => {
        if (this.peer !== peer) return;
        console.log('Peer closed');
        this.stopHeartbeat();
      });

      // 只清理本次创建的 pendingPeer，旧定时器不能误伤后来新建的 peer
      timeoutId = setTimeout(() => {
        if (this.pendingPeer === peer && !this.peer && !settled) {
          settled = true;
          this.pendingPeer = null;
          peer.destroy();
          reject(new Error('连接超时，请检查网络后重试'));
        }
      }, 15000);
    });
  }

  /**
   * 处理新连接
   */
  handleNewConnection(conn) {
    this.connections.push(conn);
    this.applyFasterChunking(conn);
    this.installWireProtocol(conn);

    conn.on('open', () => {
      console.log('Connection opened with:', conn.peer);
      this.app.pendingConnections.add(conn.peer);

      if (!this.app.isHost && this.app.roomId && conn.peer === this.app.roomId) {
        // 加入者连接到房主成功
        this.app.devices[this.app.roomId] = {
          id: this.app.roomId,
          nickname: '房主',
          joinedAt: Date.now()
        };
        this.app.ui.renderDevicesList(this.app.devices, this.app.peerId, this.app.isHost);
        this.app.connectToAllDevices();
        setTimeout(() => {
          conn.send({ type: 'request-devices', from: this.app.peerId });
        }, 300);
        // 加入者连接到房主成功后更新状态并跳转
        this.app.ui.updateConnectionStatus('connected', '已连接');
        this.app.ui.switchTab('file');
      }

      if (this.app.isHost && conn.peer !== this.app.peerId) {
        // 房主收到新连接
        const nicknameFromMeta = this.app.sanitizeNickname(conn.metadata?.nickname);
        if (!this.app.devices[conn.peer]) {
          this.app.devices[conn.peer] = {
            id: conn.peer,
            nickname: nicknameFromMeta,
            joinedAt: Date.now()
          };
          this.app.ui.renderDevicesList(this.app.devices, this.app.peerId, this.app.isHost);
          this.app.broadcastNewDeviceImmediate(conn.peer, nicknameFromMeta);
        }
        // 房主有新设备加入时更新状态
        const otherDevicesCount = Object.keys(this.app.devices).length - 1;
        if (otherDevicesCount > 0) {
          this.app.ui.updateConnectionStatus('connected', `${otherDevicesCount} 个设备已连接`);
        }
      }

      this.app.sendNickname(conn);
    });

    conn.on('data', (raw) => {
      this.handleIncomingWireData(conn, raw);
    });

    conn.on('close', () => {
      console.log('Connection closed with:', conn.peer);
      this.app.pendingConnections.delete(conn.peer);
      this.app.removeDevice(conn.peer);
      this.connections = this.connections.filter(c => c !== conn);
    });

    conn.on('error', (err) => {
      console.error('Connection error:', err);
      this.app.showToast('连接错误', 'error');
    });
  }

  /**
   * PeerJS 默认把每条消息再拆成约 16KB 的小包。
   * 文件块已经是 256KB，把这里调到 60KB 能显著减少拆包/拼包次数和内存拷贝；
   * 60KB 也给 Chrome/Edge/Firefox/Safari 的 DataChannel 消息上限留了余量。
   */
  applyFasterChunking(conn) {
    if (conn && conn.chunker && typeof conn.chunker === 'object') {
      conn.chunker.chunkedMTU = 60 * 1024;
    }
  }

  /**
   * 绕过 PeerJS 的 BinaryPack 序列化：
   * - 控制消息用 JSON 字符串发送；
   * - file-chunk 先发一条 JSON 头（声明下一帧是二进制），紧接着直接发原始 ArrayBuffer。
   * 同一条 DataChannel 保序，因此下一帧一定是本块的二进制数据。
   * raw 连接直接调用 dataChannel.send，绕过 PeerJS 内部的 8MB 缓冲阈值，
   * 这样应用层 12MB 窗口才能真正生效。
   */
  installWireProtocol(conn) {
    if (!conn || typeof conn.send !== 'function' || conn.__fileshareWire) return;
    conn.__fileshareWire = true;
    const originalSend = conn.send.bind(conn);

    const sendPayload = (payload) => {
      const dataChannel = conn.dataChannel;
      if (conn.serialization === 'raw' && dataChannel &&
          dataChannel.readyState === 'open' && typeof dataChannel.send === 'function') {
        dataChannel.send(payload);
        return;
      }
      return originalSend(payload);
    };

    conn.send = (message) => {
      if (message && message.type === 'file-chunk' && message.chunk != null) {
        const { chunk, ...header } = message;
        sendPayload(JSON.stringify({ ...header, chunkNext: true }));
        sendPayload(chunk);
        return;
      }
      return sendPayload(typeof message === 'string' ? message : JSON.stringify(message));
    };
  }

  handleIncomingWireData(conn, raw) {
    if (typeof raw === 'string') {
      let data;
      try {
        data = JSON.parse(raw);
      } catch (error) {
        return;
      }
      if (data && data.type === 'file-chunk' && data.chunkNext === true) {
        conn.__pendingChunkHeader = data;
        return;
      }
      this.app.handleData(data, conn);
      return;
    }

    if (raw instanceof ArrayBuffer || ArrayBuffer.isView(raw)) {
      const header = conn.__pendingChunkHeader;
      if (!header) return;
      conn.__pendingChunkHeader = null;
      const { chunkNext, ...data } = header;
      data.chunk = raw;
      this.app.handleData(data, conn);
    }
  }

  /**
   * 连接到房间
   */
  connectToRoom(roomId, timeoutMs = 8000) {
    return new Promise((resolve) => {
      if (!this.peer) {
        resolve(false);
        return;
      }

      let conn;
      try {
        conn = this.peer.connect(roomId, {
          reliable: true,
          serialization: 'raw',
          metadata: { nickname: this.app.nickname }
        });
        this.handleNewConnection(conn);
      } catch (error) {
        console.error('Failed to connect to room:', error);
        this.app.showToast('连接房间失败', 'error');
        resolve(false);
        return;
      }

      if (conn.open) {
        resolve(true);
        return;
      }

      let settled = false;
      let timer = null;
      const finish = (ok) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        resolve(ok);
      };

      conn.on('open', () => finish(true));
      conn.on('close', () => finish(false));
      conn.on('error', () => finish(false));
      timer = setTimeout(() => finish(false), timeoutMs);
    });
  }

  /**
   * 连接到指定设备
   */
  connectToDevice(deviceId) {
    const existingConn = this.connections.find(c => c.peer === deviceId && c.open);
    if (existingConn) {
      return existingConn;
    }

    try {
      const conn = this.peer.connect(deviceId, {
        reliable: true,
        serialization: 'raw',
        metadata: { nickname: this.app.nickname }
      });
      this.handleNewConnection(conn);
      return conn;
    } catch (error) {
      console.error('Failed to connect to device:', error);
      return null;
    }
  }

  /**
   * 处理 Peer 错误
   */
  handlePeerError(err) {
    const errorMap = {
      'unavailable-id': { msg: '房间号已被占用，请尝试其他房间', status: 'error' },
      'invalid-id': { msg: '房间号格式无效', status: 'error' },
      'peer-unavailable': { msg: '房间不存在或对方已离线', status: 'error' },
      'network': { msg: '网络异常，正在尝试重连...', status: 'reconnecting' },
      'disconnected': { msg: '连接已断开', status: 'reconnecting' },
      'server-error': { msg: '信令服务器错误，正在重试...', status: 'reconnecting' },
      'signaling': { msg: '信令连接异常，正在重试...', status: 'reconnecting' },
      'invalid-key': { msg: '密钥无效', status: 'error' },
      'fatal-id-collision': { msg: 'ID 冲突，请稍后重试', status: 'error' }
    };

    const handler = errorMap[err.type] || { msg: `连接错误: ${err.type || err.message}`, status: 'error' };

    this.app.showToast(handler.msg, handler.status === 'error' ? 'error' : 'success');
    this.app.updateConnectionStatus(handler.status, handler.msg);

    const retryableErrors = ['network', 'disconnected', 'server-error', 'signaling'];
    if (retryableErrors.includes(err.type)) {
      this.attemptReconnect();
    }
  }

  /**
   * 处理断开连接
   */
  handleDisconnect() {
    this.stopHeartbeat();
    if (this.app.roomId && !this.isReconnecting) {
      this.app.showToast('连接断开，正在尝试重连...', 'success');
      this.attemptReconnect();
    }
  }

  /**
   * 尝试重连（带指数退避和状态保持）
   */
  async attemptReconnect() {
    if (this.isReconnecting || this.reconnectAttempts >= this.maxReconnectAttempts) {
      if (this.reconnectAttempts >= this.maxReconnectAttempts && this.app.roomId) {
        this.app.showToast('重连失败，请刷新页面重试', 'error');
        this.app.updateConnectionStatus('error', '重连失败');
      }
      return;
    }

    this.isReconnecting = true;
    this.reconnectAttempts++;
    const delay = this.reconnectDelay * Math.pow(2, this.reconnectAttempts - 1);
    this.app.updateConnectionStatus('reconnecting', `重连中 (${this.reconnectAttempts}/${this.maxReconnectAttempts})...`);
    this.app.showToast(`尝试重连... (${this.reconnectAttempts}/${this.maxReconnectAttempts})`, 'success');

    await Utils.delay(delay);

    try {
      if (this.app.isHost) {
        await this.initPeer(this.app.roomId);
        this.app.devices[this.app.peerId] = {
          id: this.app.peerId,
          nickname: this.app.nickname,
          joinedAt: Date.now()
        };
        this.app.ui.renderDevicesList(this.app.devices, this.app.peerId, this.app.isHost);
        this.app.ui.updateConnectionStatus('waiting', '等待连接');
        this.app.ui.showToast('重连成功！', 'success');
      } else {
        await this.initPeer();
        this.app.devices[this.app.peerId] = {
          id: this.app.peerId,
          nickname: this.app.nickname,
          joinedAt: Date.now()
        };
        this.app.ui.renderDevicesList(this.app.devices, this.app.peerId, this.app.isHost);
        await Utils.delay(500);
        const connected = await this.connectToRoom(this.app.roomId);
        if (!connected) throw new Error('重连房间失败');
      }
      this.isReconnecting = false;
      this.reconnectAttempts = 0;
    } catch (error) {
      console.error('Reconnect failed:', error);
      this.isReconnecting = false;
      this.attemptReconnect();
    }
  }

  /**
   * 启动心跳
   */
  startHeartbeat() {
    this.stopHeartbeat();
    this.heartbeatInterval = setInterval(() => {
      const openConnections = this.connections.filter(c => c.open);
      openConnections.forEach(conn => {
        if (conn.peer !== this.app.peerId) {
          try {
            conn.send({ type: 'heartbeat', time: Date.now() });
          } catch (e) {
            console.warn('Failed to send heartbeat:', e);
          }
        }
      });
    }, 10000);
  }

  /**
   * 停止心跳
   */
  stopHeartbeat() {
    if (this.heartbeatInterval) {
      clearInterval(this.heartbeatInterval);
      this.heartbeatInterval = null;
    }
  }

  /**
   * 断开所有连接
   */
  disconnectAll() {
    this.stopHeartbeat();
    this.connections.forEach(conn => {
      if (conn.open) {
        conn.close();
      }
    });
    this.connections = [];

    // 先置空再 destroy，防止事件回调触发新一轮重连
    const peer = this.peer;
    const pending = this.pendingPeer;
    this.peer = null;
    this.pendingPeer = null;
    if (peer) peer.destroy();
    if (pending) pending.destroy();

    this.reconnectAttempts = 0;
    this.isReconnecting = false;
  }
}

// ==========================================
// 模块5: UI 控制器 (UIController)
// ==========================================
class UIController {
  constructor(app) {
    this.app = app;
    this.elements = {};
    this.hasAutoSwitched = false; // 是否已经因"连接成功"自动跳转过文件页
    this.initElements();
    this.initEventListeners();
  }

  initElements() {
    this.elements = {
      nicknameInput: document.getElementById('nicknameInput'),
      createRoomBtn: document.getElementById('createRoomBtn'),
      joinRoomBtn: document.getElementById('joinRoomBtn'),
      cancelJoinBtn: document.getElementById('cancelJoinBtn'),
      disconnectBtn: document.getElementById('disconnectBtn'),
      confirmJoinBtn: document.getElementById('confirmJoinBtn'),
      roomDisplay: document.getElementById('roomDisplay'),
      roomShare: document.getElementById('roomShare'),
      roomShareCode: document.getElementById('roomShareCode'),
      copyRoomBtn: document.getElementById('copyRoomBtn'),
      joinInputDisplay: document.getElementById('joinInputDisplay'),
      roomId: document.getElementById('roomId'),
      connectionStatus: document.getElementById('connectionStatus'),
      fileConnectionStatus: document.getElementById('file-connection-status'),
      messageConnectionStatus: document.getElementById('message-connection-status'),
      roomIdInput: document.getElementById('roomIdInput'),
      devicesList: document.getElementById('devicesList'),
      devicesListContent: document.getElementById('devicesListContent'),
      fileTargetRoom: document.querySelector('input[name="fileTarget"][value="room"]'),
      fileTargetSpecific: document.querySelector('input[name="fileTarget"][value="specific"]'),
      fileTargetDevices: document.getElementById('fileTargetDevices'),
      fileTargetDevicesList: document.getElementById('fileTargetDevicesList'),
      messageTargetRoom: document.querySelector('input[name="messageTarget"][value="room"]'),
      messageTargetSpecific: document.querySelector('input[name="messageTarget"][value="specific"]'),
      messageTargetDevices: document.getElementById('messageTargetDevices'),
      messageTargetDevicesList: document.getElementById('messageTargetDevicesList'),
      dropZone: document.getElementById('dropZone'),
      fileInput: document.getElementById('fileInput'),
      fileList: document.getElementById('fileList'),
      sendFilesBtn: document.getElementById('sendFilesBtn'),
      clearProgressBtn: document.getElementById('clearProgressBtn'),
      messageInput: document.getElementById('messageInput'),
      sendMessageBtn: document.getElementById('sendMessageBtn'),
      messagesList: document.getElementById('messagesList'),
      progressList: document.getElementById('progressList'),
      progressSection: document.querySelector('.progress-section'),
      transferHistory: document.getElementById('transferHistory'),
      receivedFilesList: document.getElementById('receivedFilesList'),
      toast: document.getElementById('toast')
    };
  }

  initEventListeners() {
    // Tab 切换事件
    const tabItems = document.querySelectorAll('.tab-item');
    tabItems.forEach(item => {
      item.addEventListener('click', () => {
        const tabName = item.dataset.tab;
        this.switchTab(tabName);
      });
    });

    this.elements.createRoomBtn.addEventListener('click', () => this.app.createRoom());
    this.elements.joinRoomBtn.addEventListener('click', () => this.showJoinForm());
    this.elements.confirmJoinBtn.addEventListener('click', () => this.app.joinRoom());
    this.elements.cancelJoinBtn.addEventListener('click', () => this.cancelJoin());
    this.elements.disconnectBtn.addEventListener('click', () => this.app.disconnect());
    
    if (this.elements.copyRoomBtn) {
      this.elements.copyRoomBtn.addEventListener('click', () => {
        const code = this.elements.roomShareCode.textContent;
        navigator.clipboard.writeText(code).then(() => {
          this.showToast('已复制: ' + code, 'success');
        }).catch(() => {
          this.showToast('复制失败', 'error');
        });
      });
    }
    
    this.elements.roomIdInput.addEventListener('keypress', (e) => {
      if (e.key === 'Enter') this.app.joinRoom();
    });
    
    this.elements.roomIdInput.addEventListener('input', (e) => {
      e.target.value = e.target.value.replace(/\D/g, '');
    });

    this.elements.fileInput.addEventListener('change', (e) => this.app.handleFileSelect(e));
    this.elements.sendFilesBtn.addEventListener('click', () => this.app.sendFiles());
    this.elements.clearProgressBtn.addEventListener('click', () => this.app.clearProgress());
    this.elements.sendMessageBtn.addEventListener('click', () => this.app.sendMessage());

    if (this.elements.fileTargetRoom) {
      this.elements.fileTargetRoom.addEventListener('change', () => {
        this.app.onFileTargetChange();
      });
    }
    if (this.elements.fileTargetSpecific) {
      this.elements.fileTargetSpecific.addEventListener('change', () => {
        this.app.onFileTargetChange();
      });
    }
    if (this.elements.messageTargetRoom) {
      this.elements.messageTargetRoom.addEventListener('change', () => {
        this.app.onMessageTargetChange();
      });
    }
    if (this.elements.messageTargetSpecific) {
      this.elements.messageTargetSpecific.addEventListener('change', () => {
        this.app.onMessageTargetChange();
      });
    }

    this.elements.dropZone.addEventListener('click', () => {
      this.elements.fileInput.click();
    });

    this.elements.dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      e.stopPropagation();
      this.elements.dropZone.classList.add('dragover');
    });

    this.elements.dropZone.addEventListener('dragleave', (e) => {
      e.preventDefault();
      e.stopPropagation();
      this.elements.dropZone.classList.remove('dragover');
    });

    this.elements.dropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      e.stopPropagation();
      this.elements.dropZone.classList.remove('dragover');
      if (e.dataTransfer.files.length > 0) {
        this.app.handleFileDrop(e.dataTransfer.files);
      }
    });

    this.elements.nicknameInput.addEventListener('input', (e) => {
      this.app.nickname = e.target.value.trim();
      localStorage.setItem('nickname', this.app.nickname);
    });

    this.elements.messageInput.addEventListener('keypress', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        this.app.sendMessage();
      }
    });

    // 待发送文件列表：删除按钮（事件委托，只绑定一次）
    this.elements.fileList.addEventListener('click', (e) => {
      const removeBtn = e.target.closest('.file-remove');
      if (removeBtn) {
        const fileItem = removeBtn.closest('.file-item');
        const index = parseInt(fileItem.dataset.index, 10);
        if (!isNaN(index) && index >= 0 && index < this.app.filesToSend.length) {
          this.app.removeFile(index);
        }
      }
    });
  }

  switchTab(tabName) {
    document.querySelectorAll('.tab-item').forEach(item => {
      item.classList.remove('active');
    });
    
    document.querySelectorAll('.tab-content').forEach(content => {
      content.classList.remove('active');
    });

    const activeTab = document.querySelector(`.tab-item[data-tab="${tabName}"]`);
    const activeContent = document.getElementById(`${tabName}-content`);
    
    if (activeTab) {
      activeTab.classList.add('active');
    }
    if (activeContent) {
      activeContent.classList.add('active');
    }
  }

  showJoinForm() {
    this.elements.roomDisplay.classList.add('hidden');
    this.elements.joinInputDisplay.classList.remove('hidden');
    this.elements.createRoomBtn.classList.add('hidden');
    this.elements.joinRoomBtn.classList.add('hidden');
    this.elements.confirmJoinBtn.classList.remove('hidden');
    this.elements.cancelJoinBtn.classList.remove('hidden');
    this.elements.roomIdInput.focus();
  }

  cancelJoin() {
    this.elements.roomDisplay.classList.remove('hidden');
    this.elements.joinInputDisplay.classList.add('hidden');
    this.elements.createRoomBtn.classList.remove('hidden');
    this.elements.joinRoomBtn.classList.remove('hidden');
    this.elements.confirmJoinBtn.classList.add('hidden');
    this.elements.cancelJoinBtn.classList.add('hidden');
    this.elements.roomIdInput.value = '';
  }

  showToast(message, type = 'success') {
    this.elements.toast.textContent = message;
    this.elements.toast.className = 'toast show ' + type;
    
    setTimeout(() => {
      this.elements.toast.classList.remove('show');
    }, 3000);
  }

  updateConnectionStatus(status, message) {
    this.elements.connectionStatus.textContent = message;
    this.elements.connectionStatus.className = 'status ' + status;
    
    if (this.elements.fileConnectionStatus) {
      this.elements.fileConnectionStatus.textContent = message;
      this.elements.fileConnectionStatus.className = 'status ' + status;
    }
    
    if (this.elements.messageConnectionStatus) {
      this.elements.messageConnectionStatus.textContent = message;
      this.elements.messageConnectionStatus.className = 'status ' + status;
    }
    
    // 仅在本次会话第一次连接成功时自动跳转到文件页，
    // 之后其他设备加入不再打断用户当前所在页面
    if (status === 'connected' && !this.hasAutoSwitched) {
      this.hasAutoSwitched = true;
      this.switchTab('file');
    }
  }

  renderDevicesList(devices, peerId, isHost) {
    let deviceIds = Object.keys(devices).filter(id => id !== peerId);
    
    if (isHost) {
      deviceIds = deviceIds.filter(id => id !== this.app.roomId);
    }
    
    if (deviceIds.length === 0) {
      this.elements.devicesList.classList.add('hidden');
      return;
    }

    this.elements.devicesList.classList.remove('hidden');

    const icons = ['💻', '📱', '📱', '📱', '📱', '💻', '📱', '💻'];
    
    this.elements.devicesListContent.innerHTML = deviceIds.map((id, index) => {
      const device = devices[id];
      const nickname = String(device?.nickname ?? '匿名');
      const icon = nickname.includes('手机') ? '📱' :
                   nickname.includes('电脑') ? '💻' :
                   icons[index % icons.length];
      return `
        <div class="device-item">
          <span class="device-icon">${icon}</span>
          <span class="device-name">${Utils.escapeHtml(nickname)}</span>
          <span class="device-status"></span>
        </div>
      `;
    }).join('');
  }

  renderTargetDevicesList(type, devices, peerId, selectedTargets) {
    const deviceList = type === 'file' 
      ? this.elements.fileTargetDevicesList 
      : this.elements.messageTargetDevicesList;

    const deviceIds = Object.keys(devices).filter(id => id !== peerId);

    if (deviceIds.length === 0) {
      deviceList.innerHTML = '<div class="empty-tip">暂无可选择的设备</div>';
      return;
    }

    const icons = ['💻', '📱', '📱', '📱', '📱', '💻', '📱', '💻'];

    deviceList.innerHTML = deviceIds.map((id, index) => {
      const device = devices[id];
      const nickname = String(device?.nickname ?? '匿名');
      const icon = nickname.includes('手机') ? '📱' :
                   nickname.includes('电脑') ? '💻' :
                   icons[index % icons.length];
      const isSelected = selectedTargets.has(id);

      return `
        <div class="target-device-item ${isSelected ? 'selected' : ''}" data-device-id="${Utils.escapeHtml(id)}" data-type="${type}">
          <input type="checkbox" ${isSelected ? 'checked' : ''}>
          <span class="target-device-checkbox"></span>
          <span class="target-device-icon">${icon}</span>
          <span class="target-device-name">${Utils.escapeHtml(nickname)}</span>
        </div>
      `;
    }).join('');

    deviceList.querySelectorAll('.target-device-item').forEach(item => {
      item.addEventListener('click', () => {
        const deviceId = item.dataset.deviceId;
        const itemType = item.dataset.type;
        const targets = itemType === 'file' 
          ? this.app.selectedFileTargets 
          : this.app.selectedMessageTargets;

        if (targets.has(deviceId)) {
          targets.delete(deviceId);
          item.classList.remove('selected');
          item.querySelector('input').checked = false;
        } else {
          targets.add(deviceId);
          item.classList.add('selected');
          item.querySelector('input').checked = true;
        }
      });
    });
  }

  renderFileList(files) {
    this.elements.fileList.innerHTML = files.map((file, index) => `
      <div class="file-item" data-index="${index}">
        <div class="file-info">
          <span class="file-icon">${Utils.getFileIcon(file.name)}</span>
          <div class="file-details">
            <span class="file-name">${Utils.escapeHtml(file.name)}</span>
            <span class="file-size">${Utils.formatFileSize(file.size)}</span>
          </div>
        </div>
        <button class="file-remove">×</button>
      </div>
    `).join('');
  }

  addProgressItem(task) {
    this.elements.progressSection.classList.remove('hidden');

    const existing = document.getElementById('progress-item-' + task.fileId);
    if (existing) existing.remove();

    const progressItem = document.createElement('div');
    progressItem.id = 'progress-item-' + task.fileId;
    progressItem.className = 'progress-item';
    progressItem.dataset.fileId = task.fileId;
    const canPause = task.direction !== 'receive';
    const safeFileId = Utils.escapeHtml(task.fileId);
    const pauseButton = canPause
      ? `<button class="btn-pause" data-action="pause" data-id="${safeFileId}">⏸️ 暂停</button>`
      : '';
    progressItem.innerHTML = `
      <div class="progress-header">
        <span class="progress-name">${Utils.escapeHtml(task.fileName)}</span>
        <span class="progress-status">准备中...</span>
      </div>
      <div class="progress-bar-container">
        <div class="progress-bar" style="width: 0%"></div>
      </div>
      <div class="progress-details">
        <span>0%</span>
        <span>0 B / ${Utils.formatFileSize(task.fileSize)}</span>
      </div>
      <div class="progress-actions">
        ${pauseButton}
        <button class="btn-cancel" data-action="cancel" data-id="${safeFileId}">❌ 取消</button>
      </div>
    `;

    this.elements.progressList.appendChild(progressItem);

    progressItem.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      
      const action = btn.dataset.action;
      const fileId = btn.dataset.id;
      
      if (action === 'pause' || action === 'resume') {
        const task = this.app.fileTransfer.transfers.get(fileId);
        if (!task) return;

        if (task.status === 'sending') {
          this.app.fileTransfer.pauseTransfer(fileId);
          btn.textContent = '▶️ 继续';
          btn.dataset.action = 'resume';
        } else if (task.status === 'paused') {
          this.app.fileTransfer.resumeTransfer(fileId);
          btn.textContent = '⏸️ 暂停';
          btn.dataset.action = 'pause';
        }
      } else if (action === 'cancel') {
        this.app.fileTransfer.cancelTransfer(fileId);
      }
    });
  }

  updateProgress(fileId, progress, bytes, status = null) {
    const item = document.getElementById('progress-item-' + fileId);
    if (!item) return;

    const progressBar = item.querySelector('.progress-bar');
    const progressStatus = item.querySelector('.progress-status');
    const progressDetails = item.querySelectorAll('.progress-details span');
    const progressActions = item.querySelector('.progress-actions');

    if (progressBar) {
      progressBar.style.width = progress + '%';
    }

    if (progressDetails.length >= 2) {
      const task = this.app.fileTransfer.transfers.get(fileId);
      progressDetails[0].textContent = progress + '%';
      progressDetails[1].textContent = `${Utils.formatFileSize(bytes)}${task ? ' / ' + Utils.formatFileSize(task.fileSize) : ''}`;
    }

    if (status) {
      progressStatus.textContent = status;
    }

    // 当状态是已完成时，隐藏按钮
    if (status && status.includes('已完成')) {
      if (progressActions) {
        progressActions.style.display = 'none';
      }
    }
  }

  renderMessages(messages) {
    if (messages.length === 0) {
      this.elements.messagesList.innerHTML = '<p class="empty-tip">暂无消息</p>';
      return;
    }

    this.elements.messagesList.innerHTML = messages.map(msg => `
      <div class="message-item ${Utils.escapeHtml(msg.type)}">
        <div class="message-sender">${Utils.escapeHtml(msg.sender)} · ${Utils.escapeHtml(msg.time)}</div>
        <div class="message-content">${Utils.escapeHtml(msg.content)}</div>
      </div>
    `).join('');

    this.scrollMessagesToBottom();
  }

  scrollMessagesToBottom() {
    this.elements.messagesList.scrollTop = this.elements.messagesList.scrollHeight;
  }

  addMessage(msgObj) {
    this.renderMessages(this.app.messages);
    this.scrollMessagesToBottom();
  }

  renderReceivedFiles(files) {
    if (files.length === 0) {
      this.elements.receivedFilesList.innerHTML = '<p class="empty-tip">暂无接收的文件</p>';
      return;
    }

    this.elements.receivedFilesList.innerHTML = files.map((file, index) => `
      <div class="file-item" data-index="${index}" style="cursor: pointer;">
        <div class="file-info">
          <span class="file-icon">${Utils.getFileIcon(file.name)}</span>
          <div class="file-details">
            <span class="file-name">${Utils.escapeHtml(file.name)}</span>
            <span class="file-size">${Utils.formatFileSize(file.size)}</span>
          </div>
        </div>
      </div>
    `).join('');

    this.elements.receivedFilesList.querySelectorAll('.file-item').forEach((item, index) => {
      item.addEventListener('click', () => {
        this.app.downloadFile(index);
      });
    });
  }

  renderHistory(history) {
    if (history.length === 0) {
      this.elements.transferHistory.innerHTML = '<p class="empty-tip">暂无记录</p>';
      return;
    }

    this.elements.transferHistory.innerHTML = history.map(item => `
      <div class="history-item">
        <div class="history-info">
          <span class="history-type ${Utils.escapeHtml(item.type)}">${item.type === 'sent' ? '发送' : '接收'}</span>
          <span class="history-name">${Utils.escapeHtml(item.name)}</span>
        </div>
        <span class="history-size">${Utils.formatFileSize(item.size)}</span>
      </div>
    `).join('');
  }

  clearProgressList() {
    this.elements.progressList.innerHTML = '';
    this.elements.progressSection.classList.add('hidden');
  }

  resetRoomUI() {
    this.elements.roomId.textContent = '------';
    this.elements.roomDisplay.classList.remove('hidden');
    this.elements.joinInputDisplay.classList.add('hidden');
    this.elements.createRoomBtn.classList.remove('hidden');
    this.elements.joinRoomBtn.classList.remove('hidden');
    this.elements.confirmJoinBtn.classList.add('hidden');
    this.elements.cancelJoinBtn.classList.add('hidden');
    this.elements.disconnectBtn.classList.add('hidden');
    this.elements.roomIdInput.value = '';
    this.elements.fileList.innerHTML = '';
    this.elements.sendFilesBtn.classList.add('hidden');
    this.elements.devicesList.classList.add('hidden');
    if (this.elements.roomShare) {
      this.elements.roomShare.style.display = 'none';
    }
    // 断开/重置后允许下次连接成功再次自动跳转
    this.hasAutoSwitched = false;
  }
}

// ==========================================
// 主应用类 (FileTransferApp)
// ==========================================
class FileTransferApp {
  constructor() {
    // 核心状态
    this.roomId = null;
    this.peerId = null;
    this.nickname = localStorage.getItem('nickname') || '匿名';
    this.isHost = false;
    this.devices = Object.create(null);
    this.pendingConnections = new Set();
    
    // 数据存储
    this.filesToSend = [];
    this.receivedFiles = [];
    this.transferHistory = [];
    this.messages = [];
    this.selectedFileTargets = new Set();
    this.selectedMessageTargets = new Set();

    // 管理器实例
    this.notificationManager = new NotificationManager();
    this.fileTransfer = new FileTransferManager(this);
    this.connectionManager = new ConnectionManager(this);
    this.ui = new UIController(this);

    this.init();
  }

  init() {
    this.loadNickname();
    this.ui.renderReceivedFiles(this.receivedFiles);
    this.initPageVisibilityListener();
  }

  loadNickname() {
    if (this.nickname) {
      this.ui.elements.nicknameInput.value = this.nickname;
    }
  }

  initPageVisibilityListener() {
    document.addEventListener('visibilitychange', () => {
      if (document.hidden || !this.roomId) return;
      if (this.connectionManager.isReconnecting) return;

      const openConnections = this.connectionManager.connections.filter(c => c.open);
      if (openConnections.length > 0) return;

      // 房主独自等待其他设备加入时，没有 open 连接是正常状态，不能断开
      const otherDeviceCount = Object.keys(this.devices)
        .filter(id => id !== this.peerId).length;
      if (this.isHost && otherDeviceCount === 0) return;

      // 非房主（或房主的设备全部掉线）时清理失效连接
      this.disconnect();
    });
  }

  generateRoomId() {
    const num = Math.floor(1000 + Math.random() * 9000);
    return 'yan-' + num;
  }

  async createRoom() {
    this.notificationManager.requestPermission();
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        this.roomId = this.generateRoomId();
        this.isHost = true;
        this.ui.elements.roomId.textContent = this.roomId;
        this.ui.elements.roomDisplay.classList.remove('hidden');
        this.ui.elements.joinInputDisplay.classList.add('hidden');
        this.ui.elements.createRoomBtn.classList.add('hidden');
        this.ui.elements.joinRoomBtn.classList.add('hidden');
        this.ui.elements.confirmJoinBtn.classList.add('hidden');
        this.ui.elements.cancelJoinBtn.classList.add('hidden');
        this.ui.elements.disconnectBtn.classList.remove('hidden');

        this.ui.updateConnectionStatus('waiting', '正在创建房间...');
        
        await this.connectionManager.initPeer(this.roomId);
        
        this.devices[this.peerId] = {
          id: this.peerId,
          nickname: this.nickname,
          joinedAt: Date.now()
        };
        this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
        
        const shareCode = this.roomId.replace(/^yan-/, '');
        this.ui.elements.roomShare.style.display = 'inline-flex';
        this.ui.elements.roomShareCode.textContent = shareCode;
        
        this.ui.switchTab('file');
        this.ui.hasAutoSwitched = true; // 房主已在文件页等待，后续设备加入不再强制跳转
        this.ui.showToast('房间创建成功，等待其他设备加入...', 'success');
        return;
      } catch (error) {
        console.error('Failed to create room (attempt ' + (attempt + 1) + '/3):', error);
        if (attempt < 2) {
          this.ui.showToast('创建房间失败，正在重试... (' + (attempt + 1) + '/3)', 'error');
          await Utils.delay(500);
        } else {
          this.ui.showToast('创建房间失败: ' + (error.message || '请检查网络后重试'), 'error');
          this.ui.updateConnectionStatus('error', '创建失败');
          this.disconnect();
        }
      }
    }
  }

  async joinRoom() {
    this.notificationManager.requestPermission();
    const inputRoomId = this.ui.elements.roomIdInput.value.trim();
    if (!/^\d{4}$/.test(inputRoomId)) {
      this.ui.showToast('请输入 4 位数字房间号', 'error');
      return;
    }

    const fullRoomId = 'yan-' + inputRoomId;
    this.ui.updateConnectionStatus('waiting', '正在连接...');
    this.ui.showToast('正在连接，请稍候...', 'success');

    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        this.roomId = fullRoomId;
        this.isHost = false;
        this.ui.elements.roomId.textContent = this.roomId;
        this.ui.elements.roomDisplay.classList.remove('hidden');
        this.ui.elements.joinInputDisplay.classList.add('hidden');
        this.ui.elements.createRoomBtn.classList.add('hidden');
        this.ui.elements.joinRoomBtn.classList.add('hidden');
        this.ui.elements.confirmJoinBtn.classList.add('hidden');
        this.ui.elements.cancelJoinBtn.classList.add('hidden');
        this.ui.elements.disconnectBtn.classList.remove('hidden');

        await this.connectionManager.initPeer();
        
        this.devices[this.peerId] = {
          id: this.peerId,
          nickname: this.nickname,
          joinedAt: Date.now()
        };
        this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
        
        const connected = await this.connectionManager.connectToRoom(this.roomId);
        if (!connected) {
          throw new Error('房间不存在或对方已离线');
        }
        return;
      } catch (error) {
        console.error('Failed to join room (attempt ' + (attempt + 1) + '/3):', error);
        if (attempt < 2) {
          this.ui.showToast('加入房间失败，正在重试... (' + (attempt + 1) + '/3)', 'error');
          await Utils.delay(500);
        } else {
          this.ui.showToast('加入房间失败: ' + (error.message || '请检查房间号和网络'), 'error');
          this.ui.updateConnectionStatus('error', '连接失败');
          this.disconnect();
        }
      }
    }
  }

  disconnect() {
    this.connectionManager.disconnectAll();
    this.fileTransfer.cleanupAll();
    this.ui.clearProgressList();

    this.roomId = null;
    this.isHost = false;
    this.devices = Object.create(null);
    this.filesToSend = [];
    this.selectedFileTargets.clear();
    this.selectedMessageTargets.clear();

    this.ui.resetRoomUI();
    this.ui.renderReceivedFiles(this.receivedFiles);
    this.ui.renderMessages(this.messages);
    this.ui.renderHistory(this.transferHistory);
    this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
    this.ui.updateConnectionStatus('waiting', '等待连接');
    this.ui.switchTab('settings');
    this.ui.showToast('已断开连接', 'success');
  }

  addDevice(deviceId, nickname) {
    this.devices[deviceId] = {
      id: deviceId,
      nickname: nickname,
      joinedAt: Date.now()
    };
    this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
    this.refreshTargetDeviceLists();

    const otherDevicesCount = Object.keys(this.devices).length - 1;
    if (otherDevicesCount > 0) {
      this.ui.updateConnectionStatus('connected', `${otherDevicesCount} 个设备已连接`);
    }

    if (this.isHost) {
      this.broadcastNewDevice(deviceId, nickname);
    }

    this.ui.showToast(`${nickname} 加入了房间`, 'success');
    this.notificationManager.show('新设备加入', {
      body: `${nickname} 加入了房间`
    });
  }

  broadcastNewDeviceImmediate(deviceId, nickname) {
    const notifyMessage = {
      type: 'new-device',
      deviceId: deviceId,
      nickname: nickname,
      existingDevices: []
    };

    this.broadcast(notifyMessage);
  }

  broadcastNewDevice(deviceId, nickname) {
    const otherDeviceIds = Object.keys(this.devices).filter(id => id !== deviceId && id !== this.peerId);

    const newDeviceInfo = {
      type: 'new-device',
      deviceId: deviceId,
      nickname: nickname,
      existingDevices: otherDeviceIds.map(id => ({
        deviceId: id,
        nickname: this.devices[id]?.nickname || '匿名'
      }))
    };

    const notifyExistingDevices = {
      type: 'new-device',
      deviceId: deviceId,
      nickname: nickname,
      existingDevices: []
    };

    this.connectionManager.connections.forEach(conn => {
      if (conn.open) {
        if (conn.peer === deviceId) {
          conn.send(newDeviceInfo);
        } else if (otherDeviceIds.includes(conn.peer)) {
          conn.send(notifyExistingDevices);
        }
      }
    });
  }

  removeDevice(deviceId) {
    if (this.devices[deviceId]) {
      const nickname = this.devices[deviceId].nickname;
      delete this.devices[deviceId];
      this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
      this.refreshTargetDeviceLists();
      this.ui.showToast(`${nickname} 已离开`, 'success');
      
      if (this.isHost) {
        this.broadcast({
          type: 'device-left',
          deviceId: deviceId,
          nickname: nickname
        });
      }
    }

    this.connectionManager.connections = this.connectionManager.connections.filter(c => c.peer !== deviceId);
    this.fileTransfer.handlePeerDisconnected(deviceId);

    const otherDevicesCount = Object.keys(this.devices).length - 1;
    if (otherDevicesCount > 0) {
      this.ui.updateConnectionStatus('connected', `${otherDevicesCount} 个设备已连接`);
    } else {
      this.ui.updateConnectionStatus('waiting', '等待连接');
    }
  }

  refreshTargetDeviceLists() {
    const isFileTargetExpanded = this.ui.elements.fileTargetSpecific && this.ui.elements.fileTargetSpecific.checked;
    const isMessageTargetExpanded = this.ui.elements.messageTargetSpecific && this.ui.elements.messageTargetSpecific.checked;

    if (isFileTargetExpanded) {
      this.ui.renderTargetDevicesList('file', this.devices, this.peerId, this.selectedFileTargets);
    }
    if (isMessageTargetExpanded) {
      this.ui.renderTargetDevicesList('message', this.devices, this.peerId, this.selectedMessageTargets);
    }
  }

  onFileTargetChange() {
    if (this.ui.elements.fileTargetSpecific && this.ui.elements.fileTargetSpecific.checked) {
      this.ui.elements.fileTargetDevices.classList.remove('hidden');
      this.ui.renderTargetDevicesList('file', this.devices, this.peerId, this.selectedFileTargets);
    } else {
      this.ui.elements.fileTargetDevices.classList.add('hidden');
      this.selectedFileTargets.clear();
    }
  }

  onMessageTargetChange() {
    if (this.ui.elements.messageTargetSpecific && this.ui.elements.messageTargetSpecific.checked) {
      this.ui.elements.messageTargetDevices.classList.remove('hidden');
      this.ui.renderTargetDevicesList('message', this.devices, this.peerId, this.selectedMessageTargets);
    } else {
      this.ui.elements.messageTargetDevices.classList.add('hidden');
      this.selectedMessageTargets.clear();
    }
  }

  connectToAllDevices() {
    const deviceIds = Object.keys(this.devices).filter(id => id !== this.peerId && id !== this.roomId);
    
    deviceIds.forEach(deviceId => {
      const hasConnection = this.connectionManager.connections.some(c => c.peer === deviceId && c.open);
      if (!hasConnection) {
        this.connectionManager.connectToDevice(deviceId);
      }
    });
  }

  sendNickname(conn = null) {
    const message = {
      type: 'nickname',
      nickname: this.nickname,
      from: this.peerId
    };

    if (conn) {
      conn.send(message);
    } else {
      this.broadcast(message);
    }
  }

  broadcast(data) {
    const openConnections = this.connectionManager.connections.filter(c => c.open);

    Object.keys(this.devices).forEach(deviceId => {
      if (deviceId !== this.peerId) {
        const conn = openConnections.find(c => c.peer === deviceId);
        if (conn) {
          try {
            conn.send(data);
          } catch (e) {
            console.warn('Failed to send to device:', deviceId, e);
          }
        } else {
          this.connectAndSend(deviceId, data);
        }
      }
    });
  }

  sendToTargets(targets, data) {
    if (targets.size === 0) {
      return false;
    }

    let sentCount = 0;
    targets.forEach(deviceId => {
      let conn = this.connectionManager.connections.find(c => c.peer === deviceId && c.open);

      if (conn) {
        try {
          conn.send(data);
          sentCount++;
        } catch (e) {
          console.warn('Failed to send to target:', deviceId, e);
        }
      } else {
        this.connectAndSend(deviceId, data);
      }
    });

    return sentCount > 0;
  }

  connectAndSend(deviceId, data) {
    if (this.connectionManager.peer && deviceId !== this.peerId) {
      const conn = this.connectionManager.connectToDevice(deviceId);
      if (conn) {
        conn.on('open', () => {
          conn.send(data);
        });
      }
    }
  }

  updateProgress(fileId, progress, bytes, status = null) {
    this.ui.updateProgress(fileId, progress, bytes, status);
  }

  addProgressItem(task) {
    this.ui.addProgressItem(task);
  }

  showToast(message, type = 'success') {
    this.ui.showToast(message, type);
  }

  handleFileSelect(e) {
    const files = Array.from(e.target.files);
    this.addFilesToQueue(files);
  }

  handleFileDrop(files) {
    this.addFilesToQueue(Array.from(files));
  }

  addFilesToQueue(files) {
    files.forEach(file => {
      if (!this.filesToSend.find(f => f.name === file.name && f.size === file.size)) {
        this.filesToSend.push(file);
      }
    });
    this.ui.renderFileList(this.filesToSend);
    this.ui.elements.sendFilesBtn.classList.remove('hidden');
  }

  removeFile(index) {
    this.filesToSend.splice(index, 1);
    this.ui.renderFileList(this.filesToSend);
    if (this.filesToSend.length === 0) {
      this.ui.elements.sendFilesBtn.classList.add('hidden');
    }
  }

  sendFiles() {
    if (this.filesToSend.length === 0) {
      this.ui.showToast('请选择文件', 'error');
      return;
    }

    const openConnections = this.connectionManager.connections.filter(c => c.open);
    if (openConnections.length === 0) {
      this.ui.showToast('未连接', 'error');
      return;
    }

    const isSpecificTarget = this.ui.elements.fileTargetSpecific && this.ui.elements.fileTargetSpecific.checked;
    if (isSpecificTarget && this.selectedFileTargets.size === 0) {
      this.ui.showToast('请选择接收设备', 'error');
      return;
    }

    this.clearProgress();
    
    const targets = isSpecificTarget ? this.selectedFileTargets : null;

    this.filesToSend.forEach(file => {
      const task = this.fileTransfer.createSendTask(file, targets);
      this.fileTransfer.startSend(task.fileId);
    });

    this.filesToSend = [];
    this.ui.renderFileList(this.filesToSend);
    this.ui.elements.sendFilesBtn.classList.add('hidden');
  }

  clearProgress() {
    const progressList = this.ui.elements.progressList;
    const progressSection = this.ui.elements.progressSection;
    Array.from(progressList.children).forEach(item => {
      const fileId = item.dataset.fileId || item.id.replace('progress-item-', '');
      const task = this.fileTransfer.transfers.get(fileId);
      if (!task || ['completed', 'cancelled', 'error'].includes(task.status)) {
        item.remove();
      }
    });
    if (progressList.children.length === 0) {
      progressSection.classList.add('hidden');
    }
  }

  sendMessage() {
    const message = this.ui.elements.messageInput.value.trim();
    if (!message) {
      this.ui.showToast('请输入内容', 'error');
      return;
    }

    const openConnections = this.connectionManager.connections.filter(c => c.open);
    if (openConnections.length === 0) {
      this.ui.showToast('未连接', 'error');
      return;
    }

    const isSpecificTarget = this.ui.elements.messageTargetSpecific && this.ui.elements.messageTargetSpecific.checked;
    if (isSpecificTarget && this.selectedMessageTargets.size === 0) {
      this.ui.showToast('请选择接收设备', 'error');
      return;
    }

    const messageData = {
      type: 'message',
      content: message,
      senderName: this.nickname || '我',
      time: new Date().toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })
    };

    if (isSpecificTarget) {
      this.sendToTargets(this.selectedMessageTargets, messageData);
    } else {
      this.broadcast(messageData);
    }

    this.addMessage(message, this.nickname || '我', 'sent', '刚刚');
    this.ui.elements.messageInput.value = '';
  }

  addMessage(content, sender, type, time) {
    const msgObj = { content, sender, type, time };
    this.messages.push(msgObj);
    this.ui.addMessage(msgObj);
  }

  handleData(data, conn) {
    if (!data || typeof data !== 'object' || typeof data.type !== 'string' || !conn) return;

    if (data.type === 'heartbeat') {
      return;
    } else if (data.type === 'nickname') {
      if (typeof data.nickname !== 'string') return;
      const nickname = this.sanitizeNickname(data.nickname);
      this.pendingConnections.delete(conn.peer);

      const wasNewDevice = !this.devices[conn.peer];
      this.devices[conn.peer] = {
        id: conn.peer,
        nickname,
        joinedAt: this.devices[conn.peer]?.joinedAt || Date.now()
      };
      this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
      this.refreshTargetDeviceLists();

      const otherDevicesCount = Object.keys(this.devices).length - 1;
      if (otherDevicesCount > 0) {
        this.ui.updateConnectionStatus('connected', `${otherDevicesCount} 个设备已连接`);
      }

      if (wasNewDevice) {
        this.ui.showToast(`${nickname} 加入了房间`, 'success');
        if (this.isHost) {
          setTimeout(() => this.broadcastNewDevice(conn.peer, nickname), 500);
        }
      }
    } else if (data.type === 'request-devices') {
      if (this.isHost) {
        const devicesList = Object.keys(this.devices)
          .filter(id => id !== this.peerId && id !== data.from)
          .map(id => ({
            deviceId: id,
            nickname: this.devices[id]?.nickname || '匿名'
          }));
        conn.send({
          type: 'devices-list',
          devices: devicesList
        });
      }
    } else if (data.type === 'devices-list') {
      if (Array.isArray(data.devices)) {
        data.devices.forEach(dev => {
          if (!dev || !Utils.isValidDeviceId(dev.deviceId)) return;
          if (dev.deviceId !== this.peerId && !this.devices[dev.deviceId]) {
            this.devices[dev.deviceId] = {
              id: dev.deviceId,
              nickname: this.sanitizeNickname(dev.nickname),
              joinedAt: Date.now()
            };
          }
        });
        this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
        this.refreshTargetDeviceLists();
        if (!this.isHost) {
          this.connectToAllDevices();
        }
      }
    } else if (data.type === 'new-device') {
      this.handleNewDevice(data);
    } else if (data.type === 'device-left') {
      if (Utils.isValidDeviceId(data.deviceId) && this.devices[data.deviceId]) {
        const nickname = this.devices[data.deviceId].nickname;
        delete this.devices[data.deviceId];
        this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
        this.refreshTargetDeviceLists();
        this.ui.showToast(`${nickname} 已离开`, 'success');
      }
      this.connectionManager.connections = this.connectionManager.connections
        .filter(c => c.peer !== data.deviceId);
      const otherDevicesCount = Object.keys(this.devices).length - 1;
      if (otherDevicesCount <= 0) {
        this.ui.updateConnectionStatus('waiting', '等待连接');
      }
    } else if (data.type === 'file-meta') {
      this.fileTransfer.handleFileMeta(data, conn).catch(error => {
        console.error('handleFileMeta failed:', error);
      });
    } else if (data.type === 'file-ready') {
      this.fileTransfer.handleReady(data.fileId, conn.peer);
    } else if (data.type === 'file-ack') {
      this.fileTransfer.handleAck(data.fileId, conn.peer, data.receivedChunks);
    } else if (data.type === 'file-rejected') {
      this.fileTransfer.handleRejected(data.fileId, conn.peer, data);
    } else if (data.type === 'file-received') {
      this.fileTransfer.handleDelivered(data.fileId, conn.peer);
    } else if (data.type === 'file-failed') {
      this.fileTransfer.handleFailed(data.fileId, conn.peer, data.reason);
    } else if (data.type === 'file-chunk') {
      this.fileTransfer.handleChunk(data.fileId, data.chunk, data.chunkIndex, data.totalChunks, conn.peer);
    } else if (data.type === 'file-complete') {
      this.fileTransfer.completeReceive(data.fileId, conn.peer)
        .catch(error => console.error('completeReceive failed:', error));
    } else if (data.type === 'file-cancelled') {
      this.fileTransfer.handleCancelled(data.fileId, conn.peer);
    } else if (data.type === 'message') {
      if (typeof data.content !== 'string') return;
      const content = data.content.slice(0, 10000);
      const senderName = typeof data.senderName === 'string'
        ? data.senderName.slice(0, 40)
        : '匿名';
      const time = typeof data.time === 'string' ? data.time.slice(0, 20) : '';
      this.addMessage(content, senderName, 'received', time);

      this.notificationManager.show('收到新消息', {
        body: `${senderName}: ${content.substring(0, 50)}${content.length > 50 ? '...' : ''}`
      });
    }
  }

  sanitizeNickname(value) {
    if (typeof value !== 'string') return '匿名';
    const nickname = value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 40);
    return nickname || '匿名';
  }

  handleNewDevice(data) {
    if (!data || !Utils.isValidDeviceId(data.deviceId)) return;
    const nickname = this.sanitizeNickname(data.nickname);

    if (!this.devices[data.deviceId]) {
      this.devices[data.deviceId] = {
        id: data.deviceId,
        nickname,
        joinedAt: Date.now()
      };
      this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
      this.refreshTargetDeviceLists();
      this.ui.showToast(`${nickname} 加入了房间`, 'success');
    }

    if (Array.isArray(data.existingDevices)) {
      data.existingDevices.forEach(dev => {
        if (!dev || !Utils.isValidDeviceId(dev.deviceId)) return;
        if (!this.devices[dev.deviceId] && dev.deviceId !== this.peerId) {
          this.devices[dev.deviceId] = {
            id: dev.deviceId,
            nickname: this.sanitizeNickname(dev.nickname),
            joinedAt: Date.now()
          };
        }
      });
      this.ui.renderDevicesList(this.devices, this.peerId, this.isHost);
      this.refreshTargetDeviceLists();
      this.connectToAllDevices();
    }
  }

  addReceivedFile(name, size, blob) {
    this.receivedFiles.push({ name, size, blob, time: Date.now() });
    this.ui.renderReceivedFiles(this.receivedFiles);
  }

  downloadFile(index) {
    const file = this.receivedFiles[index];
    if (!file) return;

    const blob = file.blob;
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    // 延迟释放 URL：同步 revoke 会导致 Safari/Firefox 来不及开始下载
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  addToHistory(type, name, size) {
    this.transferHistory.unshift({ type, name, size, time: Date.now() });
    if (this.transferHistory.length > 100) {
      this.transferHistory.pop();
    }
    this.ui.renderHistory(this.transferHistory);
  }
}

// 初始化应用
const app = new FileTransferApp();
