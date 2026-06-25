# HTTP/2 Bomb (CVE-2026-49975) & Network Security Learning Workspace

这是一个为您定制的交互式网络安全学习工作区。本课程通过理论与本地容器化靶场实操相结合的方式，帮助您深度掌握 HTTP/2 协议规范、HPACK 头部压缩漏洞（HTTP/2 Bomb）机理，以及实际生产环境下的安全防御配置。

---

## 📚 课程结构 (Lessons)

本课程采用渐进式设计（Zone of Proximal Development），分为 3 个核心关卡。您可直接在浏览器中打开对应网页进行学习与交互测验：

*   **[Lesson 0: HTTP/1.x vs HTTP/2 基础对比](file:///H:/http2-bomb/lessons/0000-http1-vs-http2.html)**
    *   **核心内容**：HTTP/1.x 队头阻塞与文本头开销缺陷；HTTP/2 二进制分帧、多路复用与 HPACK 压缩原理。
    *   **交互动画**：内置图形化 Pipeline 模拟器，直观对比串行阻塞与分帧交错传输的动态过程。
*   **[Lesson 1: 深入剖析 HTTP/2 Bomb 漏洞](file:///H:/http2-bomb/lessons/0001-understanding-http2-bomb.html)**
    *   **核心内容**：HPACK 动态表带来的 70:1 内存放大效应；Slowloris 式流量窗口锁死（Window Stall）；内置协议防洪机制检测失明。
    *   **通俗比喻**：引入“餐厅黑板快捷点单与厨房挂满小票”的生动场景，将复杂的二进制流控理论化繁为简。
*   **[Lesson 2: HTTP/2 Bomb 的防御策略](file:///H:/http2-bomb/lessons/0002-mitigating-http2-bomb.html)**
    *   **核心内容**：官方补丁中的 `max_headers` 限制计数指令；回退 HTTP/1.1 等配置级缓解措施；边界网关/WAF 防御。
    *   **通俗比喻**：延续“厨房整改大戏”，通俗阐述如何通过制定“点单项限制”规避资源耗尽。

---

## 🚀 本地实验环境实操 (Hands-on Lab)

工作区在 `./lab/` 目录下预置了完整的 Docker 容器靶场与 Node.js 攻击模拟脚本，供您动手复现和验证防御效果。

### 1. 复现内存暴涨（漏洞版本测试）
确保本地 Docker 和 Node.js 环境就绪，在 PowerShell 终端运行以下命令：

```powershell
# 1. 构建漏洞版本（Nginx 1.26.0）容器镜像
docker build -t nginx-h2-poc ./lab

# 2. 运行容器（限制最大分配内存为 16GB，端口映射为 8443）
docker run -d --name nginx-h2-poc --memory=16g -p 8443:443 nginx-h2-poc

# 3. 在新窗口运行实时内存 (VmRSS) 监控
docker exec -it nginx-h2-poc /usr/bin/python3 /poc/monitor_rss.py

# 4. 执行 Node.js 模拟攻击脚本（发送 32,000 个重复索引的 HPACK 炸弹）
node ./lab/hpack_bomb.js --host 127.0.0.1 --port 8443 -n 1 --hold 60
```
*在监控窗口中，您可以直观地看到 Nginx 工作进程的内存随脚本启动瞬间飙升，并在 60 秒的 Hold 阶段被牢牢锁死。*

### 2. 验证修复效果（安全版本测试）
1. 打开 `./lab/Dockerfile`，将第一行改为已修复漏洞的官方版本：`FROM nginx:1.27.1`。
2. 打开 `./lab/nginx.conf`，在 `server` 块内加入：`max_headers 500;` 限制单次请求头部数。
3. 重新执行以下命令重新部署并测试：
```powershell
docker rm -f nginx-h2-poc
docker build -t nginx-h2-poc ./lab
docker run -d --name nginx-h2-poc --memory=16g -p 8443:443 nginx-h2-poc
node ./lab/hpack_bomb.js --host 127.0.0.1 --port 8443 -n 1 --hold 60
```
*此时，攻击将被 Nginx 阻断（控制台将提示 GOAWAY 或连接断开），且内存监控显示 VmRSS 几乎没有任何上涨。*

---

## 🛠️ 关于教学机制与文档结构 (Skill & Files)

### 1. 生成机制
本课程是利用 Agent 体系中的 **`teach` 技能** 生成并维护的。该技能将当前代码目录视为一个“状态化的教学空间”，支持多轮学习进度跟踪、课程内容自适应调整（ZPD 理论），并在浏览器中生成美观的、支持课后测验的课时页面。

### 2. 核心 Markdown 文件说明
本工作区根目录下包含多个专职 Markdown 文件，它们不是零散的零碎文件，而是教学系统的重要组成部分：

*   **[MISSION.md](file:///H:/http2-bomb/MISSION.md)**：**学习使命指南**。定义并锚定了本次学习的最终现实目标与衡量指标，确保学习紧贴实际安全和研发需求。
*   **[GLOSSARY.md](file:///H:/http2-bomb/GLOSSARY.md)**：**主题词汇表**。统一维护了本课题中所有专业名词的权威释义（如 HPACK、流控、VmRSS、Slowloris），保证各课时与对话中的概念和表述完全一致。
*   **[RESOURCES.md](file:///H:/http2-bomb/RESOURCES.md)**：**推荐学习资源**。归纳了由安全专家推荐的一手高信度知识源头（如 RFC、Calif 研究博文）和安全前沿讨论社区，保护知识不失真。
*   **[NOTES.md](file:///H:/http2-bomb/NOTES.md)**：**教师随手记**。用于记录您的学习偏好、技术背景储备（例如熟悉 React Fiber）以及后续关卡的备忘策略。
*   **[learning-records/](file:///H:/http2-bomb/learning-records/)**：**学习足迹记录**（类似于 ADR 决策记录）。保存了您在各阶段的心得与高水平类比思维（如将 HTTP/2 分帧类比为 React Fiber），用来辅助计算后续的最优学习曲线。

