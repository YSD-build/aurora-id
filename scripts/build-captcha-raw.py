#!/usr/bin/env python3
"""把 public/captcha/ 下的验证码底图转换为服务端裁剪用的原始 RGB 像素文件。

用法：python3 scripts/build-captcha-raw.py
依赖：Pillow（仅构建时使用；运行时零依赖，服务端只读取 .rgb 原始像素并自行编码 PNG）。

输出：src/captcha/raw/<文件名>.rgb（320×160×3 字节，RGB 顺序）。
自定义图片 URL 或缺少 raw 数据时，验证码自动回退到“前端遮罩兼容模式”。
"""
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / 'public' / 'captcha'
DST = ROOT / 'src' / 'captcha' / 'raw'
WIDTH, HEIGHT = 320, 160

def main():
    DST.mkdir(parents=True, exist_ok=True)
    count = 0
    for p in sorted(SRC.iterdir()):
        if p.suffix.lower() not in ('.jpg', '.jpeg', '.png', '.webp'):
            continue
        im = Image.open(p).convert('RGB')
        if im.size != (WIDTH, HEIGHT):
            im = im.resize((WIDTH, HEIGHT), Image.LANCZOS)
        out = DST / (p.stem + '.rgb')
        out.write_bytes(im.tobytes())
        print(f'{p.name} -> {out.relative_to(ROOT)} ({out.stat().st_size} bytes)')
        count += 1
    print(f'done: {count} images')

if __name__ == '__main__':
    main()
