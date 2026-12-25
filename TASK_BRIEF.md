# Track ⑨ — Virtax Holiday Hackathon（9 天冲冠任务简报）

- **所属 Project**：`ai-whitehat-hunter` (`3da2d850-4e55-4d9b-9df2-bc015ce84ef9`)
- **独立工作目录**：`/Users/zhangyushun/.gemini/antigravity/scratch/ai-whitehat-hunter/track9-virtax-hackathon`（严禁修改其他兄弟赛道目录）
- **创建时间**：2026-12-24
- **目标赛事**：**Virtax Holiday Hackathon**（主办方：Azin Tech Operating Company B.V. / boxd）
  - **官网入口**：https://virtax.dev/
  - **赛期**：2026-12-21 ～ **2027-01-02 23:59 CET**（截至 2026-12-24 仅剩约 9 天）
  - **奖池**：**$15,000 现金**（第一名 **$10,000**，待 Day-0 核验完整奖项分配）
  - **方向**：Linux 基建 / SDK / eBPF 工具 / 托管服务（必须实际运行在 Virtax 环境上）

---

## 第一阶段目标（先调研对齐，暂不直接写业务代码）

用户已明确表示希望**先与你探讨选题与可行性**，请优先完成以下 Day-0 门控核验并向用户汇报：

1. **Day-0 资格与发奖核验（最高优先级）**：
   - 访问并阅读 `https://virtax.dev/` 及官方文档/黑客松规则页（必要时用只读浏览器查看页面，调用 `browser` 子代理时传 `Model="inherit"`）。
   - 核实：
     - **中国大陆个人开发者**是否完全符合领奖资格？
     - **奖金发放方式**（电汇 / Wise / PayPal / 加密货币 / Stripe 等）与 KYC/税务要求？
     - **完整奖项明细**（1st / 2nd / 3rd / 特别奖）与**评审打分维度**？
     - **截止时间精确换算为北京时间（UTC+8）**。
     - **强制提交物料清单**（仓库、视频、部署在 Virtax 的实跑证明、README 要求、是否需进 Discord `#virtax-hackathon` 注册等）。

2. **Virtax 技术底座速查**：
   - 弄清 Virtax 到底是什么产品形态（微虚拟机 / Linux 沙箱 / 托管容器 / 裸金属 / API / CLI / 免费额度 / 权限边界，例如是否支持 root、eBPF、kernel headers、公网暴露端口、WebSocket 等）。
   - 确认本地 macOS 能否顺畅对接 Virtax CLI/API，以及注册/试用是否零成本。

3. **提出 2～3 个高胜率差异化选题方案（供用户拍板）**：
   - 结合用户背景（资深底层系统 / GPU-DCU 算子与性能分析 / 量化与 Web3 基础设施背景）以及 Virtax 真实能力，提出 2～3 个**直击评委痛点、拒绝套壳、能在 6～7 天内跑出真实硬核 Demo** 的方案。
   - 每个方案简明给出：核心卖点、为什么强依赖 Virtax（不是随便换个 VPS 就能跑的套壳）、最小可验证闭环（MVP）、主要风险点。

---

## 工程与包装规范（选题拍板后启用）

- 优先读取并复用本地已安装技能：
  - `/Users/zhangyushun/.codex/skills/hackathon-packaging-studio/SKILL.md`
  - `/Users/zhangyushun/.codex/skills/scifi-frontend-viz/SKILL.md`
  - `/Users/zhangyushun/.codex/skills/studio-demo-video/SKILL.md`
  - `/Users/zhangyushun/.codex/skills/unslop/SKILL.md`
- 严守合规边界：不绕过任何访问控制或 CAPTCHA；不保存密码/Token/私钥到仓库；所有对外提交前由用户确认。
