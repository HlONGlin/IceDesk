import react from '@vitejs/plugin-react';
import tailwind from '@tailwindcss/vite';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react(), tailwind()],
  clearScreen: false,
  server: { host: '127.0.0.1', port: 1420, strictPort: true },
  build: {
    // 目标 ES2022 适配现代 WebView2 提升解析与执行效率
    target: 'es2022',
    // 启用压缩
    minify: 'terser',
    terserOptions: {
      compress: {
        drop_console: true,
        drop_debugger: true,
      },
    },
    rollupOptions: {
      output: {
        // 更细粒度的代码分割
        manualChunks: {
          // 核心依赖 - 总是加载
          'vendor-core': ['react', 'react-dom', 'zustand'],
          // UI 组件库
          'vendor-ui': [
            '@radix-ui/react-dialog',
            '@radix-ui/react-dropdown-menu',
            '@radix-ui/react-context-menu',
            '@radix-ui/react-switch',
          ],
          // 表格和虚拟化
          'vendor-table': ['@tanstack/react-table', '@tanstack/react-virtual'],
          // 国际化
          'vendor-i18n': ['i18next', 'react-i18next'],
          // 其他工具库
          'vendor-utils': ['lucide-react', 'qrcode', 'react-resizable-panels'],
          // YAML 编辑器（按需懒加载）
          'vendor-codemirror': ['@codemirror/state', '@codemirror/view', '@codemirror/lang-yaml'],
          // Tauri API
          'vendor-tauri': ['@tauri-apps/api'],
        },
        // 使用更好的文件名格式便于缓存
        entryFileNames: 'js/[name]-[hash].js',
        chunkFileNames: 'js/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash][extname]',
      },
    },
  },
  // 优化依赖预构建
  optimizeDeps: {
    include: [
      'react',
      'react-dom',
      'zustand',
      '@radix-ui/react-dialog',
      '@radix-ui/react-dropdown-menu',
      '@tanstack/react-table',
      '@tanstack/react-virtual',
      'i18next',
      'react-i18next',
    ],
  },
});
