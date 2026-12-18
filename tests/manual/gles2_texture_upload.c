// gles2_texture_upload -- OpenGL ES 2.0 draws on the GPU must come out
// pixel for pixel as in software, whether the vertices come from a buffer
// object or from client memory, and whatever the texture's format and width.
//
// SuperTuxKart's text was missing or smeared on the GPU (zink on Venus,
// 2026-12-18) and clean in software. The cause was the vertices, not the
// glyph textures: under Mesa's glthread a draw from client-side vertex arrays
// reaches the driver as DrawArraysInstancedBaseInstance, which zink's OpenGL
// ES 2.0 context here does not have, so Mesa raised GL_INVALID_OPERATION and
// drew nothing. setup-gpu.sh now turns glthread off on zink with a drirc
// rule (/usr/share/drirc.d/90-aok-zink.conf).
//
// Each case uploads a known pattern in one format, at an odd width, with
// GL_UNPACK_ALIGNMENT 1 or 4, whole or into the middle of a larger texture;
// draws it 1:1 with nearest sampling into a framebuffer, once from a buffer
// object and once from client arrays; and reads the result back.
//
// No window and no GL headers: EGL's surfaceless platform, and libEGL and
// libGLESv2 through dlopen. Not in the suite: it needs the GPU drivers in the
// root (sudo sh /AOK/tools/setup-gpu.sh), and gcc.
//
//   cc -O1 -o gles2_texture_upload gles2_texture_upload.c -ldl
//   LIBGL_ALWAYS_SOFTWARE=1 ./gles2_texture_upload    # the control: PASS
//   gpu-run ./gles2_texture_upload                     # PASS, naming zink
//
// Before the drirc rule (or with mesa_glthread=true) the GPU run failed every
// client-array case, "0 of N pixels drawn", with GL error 0x502 after the draw.
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *EGLDisplay, *EGLConfig, *EGLContext, *EGLSurface;
typedef int32_t EGLint;
typedef unsigned int GLenum, GLuint;
typedef int GLint, GLsizei;
typedef unsigned char GLubyte;
typedef float GLfloat;

#define EGL_PLATFORM_SURFACELESS_MESA 0x31DD
#define EGL_NONE 0x3038
#define EGL_RENDERABLE_TYPE 0x3040
#define EGL_OPENGL_ES2_BIT 0x0004
#define EGL_SURFACE_TYPE 0x3033
#define EGL_PBUFFER_BIT 0x0001
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_OPENGL_ES_API 0x30A0

#define GL_TEXTURE_2D 0x0DE1
#define GL_RGBA 0x1908
#define GL_BGRA_EXT 0x80E1
#define GL_RGB 0x1907
#define GL_ALPHA 0x1906
#define GL_LUMINANCE 0x1909
#define GL_LUMINANCE_ALPHA 0x190A
#define GL_UNSIGNED_BYTE 0x1401
#define GL_TEXTURE_MIN_FILTER 0x2801
#define GL_TEXTURE_MAG_FILTER 0x2800
#define GL_TEXTURE_WRAP_S 0x2802
#define GL_TEXTURE_WRAP_T 0x2803
#define GL_NEAREST 0x2600
#define GL_CLAMP_TO_EDGE 0x812F
#define GL_UNPACK_ALIGNMENT 0x0CF5
#define GL_PACK_ALIGNMENT 0x0D05
#define GL_FRAMEBUFFER 0x8D40
#define GL_COLOR_ATTACHMENT0 0x8CE0
#define GL_FRAMEBUFFER_COMPLETE 0x8CD5
#define GL_VERTEX_SHADER 0x8B31
#define GL_FRAGMENT_SHADER 0x8B30
#define GL_COMPILE_STATUS 0x8B81
#define GL_LINK_STATUS 0x8B82
#define GL_FLOAT 0x1406
#define GL_TRIANGLE_STRIP 0x0005
#define GL_TRIANGLES 0x0004
#define GL_RENDERBUFFER 0x8D41
#define GL_DEPTH_COMPONENT16 0x81A5
#define GL_DEPTH_ATTACHMENT 0x8D00
#define GL_DEPTH_TEST 0x0B71
#define GL_CULL_FACE 0x0B44
#define GL_LEQUAL 0x0203
#define GL_CW 0x0900
#define GL_CCW 0x0901
#define GL_DEPTH_BUFFER_BIT 0x0100
#define GL_TRIANGLE_FAN 0x0006
#define GL_BLEND 0x0BE2
#define GL_ZERO 0
#define GL_ONE 1
#define GL_SRC_ALPHA 0x0302
#define GL_ONE_MINUS_SRC_ALPHA 0x0303
#define GL_ELEMENT_ARRAY_BUFFER 0x8893
#define GL_UNSIGNED_SHORT 0x1403
#define GL_COLOR_BUFFER_BIT 0x4000
#define GL_ARRAY_BUFFER 0x8892
#define GL_STATIC_DRAW 0x88E4
#define GL_STREAM_DRAW 0x88E0
#define GL_RENDERER 0x1F01
#define GL_VERSION 0x1F02

static struct {
    EGLDisplay (*GetPlatformDisplay)(GLenum, void *, const intptr_t *);
    int (*Initialize)(EGLDisplay, EGLint *, EGLint *);
    int (*BindAPI)(GLenum);
    int (*ChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
    EGLContext (*CreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
    int (*MakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
} egl;
static struct {
    const GLubyte *(*GetString)(GLenum);
    void (*GenTextures)(GLsizei, GLuint *);
    void (*BindTexture)(GLenum, GLuint);
    void (*TexImage2D)(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void *);
    void (*TexSubImage2D)(GLenum, GLint, GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, const void *);
    void (*TexParameteri)(GLenum, GLenum, GLint);
    void (*PixelStorei)(GLenum, GLint);
    void (*GenFramebuffers)(GLsizei, GLuint *);
    void (*BindFramebuffer)(GLenum, GLuint);
    void (*FramebufferTexture2D)(GLenum, GLenum, GLenum, GLuint, GLint);
    GLenum (*CheckFramebufferStatus)(GLenum);
    GLuint (*CreateShader)(GLenum);
    void (*ShaderSource)(GLuint, GLsizei, const char *const *, const GLint *);
    void (*CompileShader)(GLuint);
    void (*GetShaderiv)(GLuint, GLenum, GLint *);
    GLuint (*CreateProgram)(void);
    void (*AttachShader)(GLuint, GLuint);
    void (*BindAttribLocation)(GLuint, GLuint, const char *);
    void (*LinkProgram)(GLuint);
    void (*GetProgramiv)(GLuint, GLenum, GLint *);
    void (*UseProgram)(GLuint);
    void (*VertexAttribPointer)(GLuint, GLint, GLenum, unsigned char, GLsizei, const void *);
    void (*EnableVertexAttribArray)(GLuint);
    void (*DisableVertexAttribArray)(GLuint);
    void (*Viewport)(GLint, GLint, GLsizei, GLsizei);
    void (*ClearColor)(GLfloat, GLfloat, GLfloat, GLfloat);
    void (*Clear)(GLenum);
    void (*DrawArrays)(GLenum, GLint, GLsizei);
    void (*DrawElements)(GLenum, GLsizei, GLenum, const void *);
    void (*GenRenderbuffers)(GLsizei, GLuint *);
    void (*BindRenderbuffer)(GLenum, GLuint);
    void (*RenderbufferStorage)(GLenum, GLenum, GLsizei, GLsizei);
    void (*FramebufferRenderbuffer)(GLenum, GLenum, GLenum, GLuint);
    void (*DeleteRenderbuffers)(GLsizei, const GLuint *);
    void (*Enable)(GLenum);
    void (*Disable)(GLenum);
    void (*DepthFunc)(GLenum);
    void (*BlendFunc)(GLenum, GLenum);
    void (*FrontFace)(GLenum);
    void (*ReadPixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void *);
    void (*Finish)(void);
    void (*DeleteTextures)(GLsizei, const GLuint *);
    void (*DeleteFramebuffers)(GLsizei, const GLuint *);
    void (*GenBuffers)(GLsizei, GLuint *);
    void (*BindBuffer)(GLenum, GLuint);
    void (*BufferData)(GLenum, intptr_t, const void *, GLenum);
} gl;
static GLuint vbo;
static GLenum (*GetError)(void);

#define LOAD(lib, tbl, prefix, name)                                          \
    do {                                                                      \
        *(void **) &tbl.name = dlsym(lib, prefix #name);                      \
        if (!tbl.name) { printf("SKIP: no %s%s\n", prefix, #name); exit(0); } \
    } while (0)

static int bpp(GLenum f) {
    switch (f) {
        case GL_RGBA: case GL_BGRA_EXT: return 4;
        case GL_RGB: return 3;
        case GL_LUMINANCE_ALPHA: return 2;
        default: return 1;
    }
}
static const char *fname(GLenum f) {
    switch (f) {
        case GL_RGBA: return "RGBA";
        case GL_BGRA_EXT: return "BGRA";
        case GL_RGB: return "RGB";
        case GL_LUMINANCE_ALPHA: return "LUMINANCE_ALPHA";
        case GL_LUMINANCE: return "LUMINANCE";
        default: return "ALPHA";
    }
}

// The byte for channel C of texel (X, Y): distinct per position and channel.
static GLubyte texel(int x, int y, int c) {
    return (GLubyte) (17 + x * 23 + y * 61 + c * 89);
}

// What sampling the texel gives, as RGBA.
static void expect_rgba(GLenum f, int x, int y, GLubyte out[4]) {
    switch (f) {
        case GL_RGBA: for (int c = 0; c < 4; c++) out[c] = texel(x, y, c); break;
        case GL_BGRA_EXT: out[0] = texel(x, y, 2); out[1] = texel(x, y, 1); out[2] = texel(x, y, 0); out[3] = texel(x, y, 3); break;
        case GL_RGB: for (int c = 0; c < 3; c++) out[c] = texel(x, y, c); out[3] = 255; break;
        case GL_LUMINANCE_ALPHA: out[0] = out[1] = out[2] = texel(x, y, 0); out[3] = texel(x, y, 1); break;
        case GL_LUMINANCE: out[0] = out[1] = out[2] = texel(x, y, 0); out[3] = 255; break;
        default: out[0] = out[1] = out[2] = 0; out[3] = texel(x, y, 0); break;
    }
}

static GLuint prog;
static int failures, cases;

// Uploads W x H in format F with unpack alignment ALIGN -- whole, or (SUB)
// into the middle of a larger texture -- draws it 1:1 and compares.
static void check(GLenum f, int w, int h, int align, int sub, int client) {
    int stride = (w * bpp(f) + align - 1) / align * align;
    GLubyte *src = calloc((size_t) stride * h, 1);
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++)
            for (int c = 0; c < bpp(f); c++)
                src[y * stride + x * bpp(f) + c] = texel(x, y, c);
    // A sub-image goes at (3, 2) in a texture 7 wider and 5 taller, cleared to
    // zero first; the draw then samples just that region.
    int tw = sub ? w + 7 : w, th = sub ? h + 5 : h, ox = sub ? 3 : 0, oy = sub ? 2 : 0;

    GLuint tex, out, fbo;
    gl.PixelStorei(GL_UNPACK_ALIGNMENT, align);
    gl.GenTextures(1, &tex);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    if (sub) {
        int zstride = (tw * bpp(f) + align - 1) / align * align;
        GLubyte *zero = calloc((size_t) zstride * th, 1);
        gl.TexImage2D(GL_TEXTURE_2D, 0, (GLint) f, tw, th, 0, f, GL_UNSIGNED_BYTE, zero);
        free(zero);
        gl.TexSubImage2D(GL_TEXTURE_2D, 0, ox, oy, w, h, f, GL_UNSIGNED_BYTE, src);
    } else {
        gl.TexImage2D(GL_TEXTURE_2D, 0, (GLint) f, w, h, 0, f, GL_UNSIGNED_BYTE, src);
    }

    gl.GenTextures(1, &out);
    gl.BindTexture(GL_TEXTURE_2D, out);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    gl.GenFramebuffers(1, &fbo);
    gl.BindFramebuffer(GL_FRAMEBUFFER, fbo);
    gl.FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, out, 0);
    if (gl.CheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
        printf("SKIP: framebuffer incomplete\n");
        exit(0);
    }
    gl.Viewport(0, 0, w, h);
    gl.ClearColor(0.5f, 0.5f, 0.5f, 0.5f);
    gl.Clear(GL_COLOR_BUFFER_BIT);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    // Texture coordinates of the region's texel edges.
    GLfloat s0 = (GLfloat) ox / tw, s1 = (GLfloat) (ox + w) / tw;
    GLfloat t0 = (GLfloat) oy / th, t1 = (GLfloat) (oy + h) / th;
    GLfloat v[] = {-1, -1, s0, t0, 1, -1, s1, t0, -1, 1, s0, t1, 1, 1, s1, t1};
    while (GetError() != 0) {}
    if (client) {
        gl.BindBuffer(GL_ARRAY_BUFFER, 0);
        gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, 16, v);
        gl.VertexAttribPointer(1, 2, GL_FLOAT, 0, 16, v + 2);
    } else {
        gl.BindBuffer(GL_ARRAY_BUFFER, vbo);
        gl.BufferData(GL_ARRAY_BUFFER, sizeof v, v, GL_STREAM_DRAW);
        gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, 16, (void *) 0);
        gl.VertexAttribPointer(1, 2, GL_FLOAT, 0, 16, (void *) 8);
    }
    gl.EnableVertexAttribArray(0);
    gl.EnableVertexAttribArray(1);
    gl.DrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    GLenum draw_error = GetError();
    GLubyte *got = malloc((size_t) w * h * 4);
    gl.PixelStorei(GL_PACK_ALIGNMENT, 1);
    gl.ReadPixels(0, 0, w, h, GL_RGBA, GL_UNSIGNED_BYTE, got);
    gl.Finish();

    int bad = 0, fx = -1, fy = -1;
    GLubyte want[4] = {0}, have[4] = {0};
    for (int y = 0; y < h && !bad; y++)
        for (int x = 0; x < w; x++) {
            GLubyte e[4];
            expect_rgba(f, x, y, e);
            if (memcmp(e, got + (y * w + x) * 4, 4) != 0) {
                bad = 1; fx = x; fy = y;
                memcpy(want, e, 4); memcpy(have, got + (y * w + x) * 4, 4);
                break;
            }
        }
    cases++;
    if (bad || draw_error) {
        // How many pixels the draw touched at all: none is a dropped draw.
        int touched = 0;
        for (int i = 0; i < w * h; i++)
            if (memcmp(got + i * 4, "\x80\x80\x80\x80", 4) != 0)
                touched++;
        failures++;
        printf("draw_%s_%s_%dx%d_align%d_%s: FAIL first wrong texel (%d,%d) want %d,%d,%d,%d got %d,%d,%d,%d; "
               "%d of %d pixels drawn; GL error 0x%x after the draw\n",
               client ? "client" : "vbo", fname(f), w, h, align, sub ? "sub" : "whole", fx, fy,
               want[0], want[1], want[2], want[3], have[0], have[1], have[2], have[3],
               touched, w * h, draw_error);
    }
    gl.DeleteFramebuffers(1, &fbo);
    GLuint t2[2] = {tex, out};
    gl.DeleteTextures(2, t2);
    free(src);
    free(got);
}

// A batch of quads in one glDrawElements, as a game draws a line of text:
// quad I covers columns 4I..4I+3 and samples texel I of a QUADS x 1 texture.
// Indices as TYPE (GL_UNSIGNED_SHORT or GL_UNSIGNED_BYTE) from client memory
// (IBO_OFFSET < 0) or from an element buffer, IBO_OFFSET bytes in; vertices
// from client memory or a buffer object.
static void check_batch(GLenum type, int ibo_offset, int client_vertices, int first_quad, int stride) {
    enum { QUADS = 24, W = QUADS * 4, H = 4 };
    GLubyte texels[QUADS * 4];
    for (int i = 0; i < QUADS * 4; i++) texels[i] = texel(i / 4, 0, i % 4);
    GLuint tex, out, fbo, ibo;
    gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);
    gl.GenTextures(1, &tex);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, QUADS, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, texels);
    gl.GenTextures(1, &out);
    gl.BindTexture(GL_TEXTURE_2D, out);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, W, H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    gl.GenFramebuffers(1, &fbo);
    gl.BindFramebuffer(GL_FRAMEBUFFER, fbo);
    gl.FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, out, 0);
    gl.Viewport(0, 0, W, H);
    gl.ClearColor(0.5f, 0.5f, 0.5f, 0.5f);
    gl.Clear(GL_COLOR_BUFFER_BIT);
    gl.BindTexture(GL_TEXTURE_2D, tex);

    // first_quad blank quads' vertices come first, so indices start past 0.
    int nv = (first_quad + QUADS) * 4;
    // STRIDE bytes a vertex: position at 0, texture coordinates in its last
    // 8 bytes, garbage between (SuperTuxKart's vertices are 36 bytes).
    GLubyte *v = malloc((size_t) nv * stride);
    memset(v, 0x7f, (size_t) nv * stride);
    for (int q = 0; q < QUADS; q++) {
        GLfloat x0 = -1 + 2.0f * q / QUADS, x1 = -1 + 2.0f * (q + 1) / QUADS, s = (q + 0.5f) / QUADS;
        GLfloat quad[16] = {x0, -1, s, 0.5f, x1, -1, s, 0.5f, x0, 1, s, 0.5f, x1, 1, s, 0.5f};
        for (int c = 0; c < 4; c++) {
            GLubyte *vert = v + ((first_quad + q) * 4 + c) * stride;
            memcpy(vert, quad + c * 4, 8);
            memcpy(vert + stride - 8, quad + c * 4 + 2, 8);
        }
    }
    if (client_vertices) {
        gl.BindBuffer(GL_ARRAY_BUFFER, 0);
        gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, stride, v);
        gl.VertexAttribPointer(1, 2, GL_FLOAT, 0, stride, v + stride - 8);
    } else {
        gl.BindBuffer(GL_ARRAY_BUFFER, vbo);
        gl.BufferData(GL_ARRAY_BUFFER, (intptr_t) nv * stride, v, GL_STREAM_DRAW);
        gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, stride, (void *) 0);
        gl.VertexAttribPointer(1, 2, GL_FLOAT, 0, stride, (void *) (intptr_t) (stride - 8));
    }
    gl.EnableVertexAttribArray(0);
    gl.EnableVertexAttribArray(1);
    int isz = type == GL_UNSIGNED_SHORT ? 2 : 1, n = QUADS * 6;
    GLubyte *idx = calloc((size_t) (ibo_offset > 0 ? ibo_offset : 0) + (size_t) n * 2, 1);
    GLubyte *ip = idx + (ibo_offset > 0 ? ibo_offset : 0);
    static const int corner[6] = {0, 1, 2, 2, 1, 3};
    for (int i = 0; i < n; i++) {
        unsigned value = (unsigned) ((first_quad + i / 6) * 4 + corner[i % 6]);
        if (isz == 2) memcpy(ip + i * 2, &(uint16_t) {(uint16_t) value}, 2);
        else ip[i] = (GLubyte) value;
    }
    while (GetError() != 0) {}
    if (ibo_offset < 0) {
        gl.BindBuffer(GL_ELEMENT_ARRAY_BUFFER, 0);
        gl.DrawElements(GL_TRIANGLES, n, type, ip);
    } else {
        gl.GenBuffers(1, &ibo);
        gl.BindBuffer(GL_ELEMENT_ARRAY_BUFFER, ibo);
        gl.BufferData(GL_ELEMENT_ARRAY_BUFFER, ibo_offset + (intptr_t) n * isz, idx, GL_STREAM_DRAW);
        gl.DrawElements(GL_TRIANGLES, n, type, (void *) (intptr_t) ibo_offset);
    }
    GLenum draw_error = GetError();
    GLubyte got[W * H * 4];
    gl.PixelStorei(GL_PACK_ALIGNMENT, 1);
    gl.ReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, got);
    gl.Finish();
    int wrong = 0, first_bad = -1;
    for (int x = 0; x < W; x++)
        for (int y = 0; y < H; y++) {
            GLubyte e[4];
            expect_rgba(GL_RGBA, x / 4, 0, e);
            if (memcmp(e, got + (y * W + x) * 4, 4) != 0) {
                if (first_bad < 0) first_bad = x;
                wrong++;
            }
        }
    cases++;
    if (wrong || draw_error) {
        failures++;
        printf("batch_stride%d_%s_%s_%s_from%d: FAIL %d of %d pixels wrong, first in quad %d; GL error 0x%x\n",
               stride, type == GL_UNSIGNED_SHORT ? "u16" : "u8",
               ibo_offset < 0 ? "client_indices" : ibo_offset ? "ibo_offset" : "ibo",
               client_vertices ? "client_vertices" : "vbo", first_quad, wrong, W * H,
               first_bad < 0 ? -1 : first_bad / 4, draw_error);
    }
    if (ibo_offset >= 0) gl.BindBuffer(GL_ELEMENT_ARRAY_BUFFER, 0);
    gl.DeleteFramebuffers(1, &fbo);
    GLuint t2[2] = {tex, out};
    gl.DeleteTextures(2, t2);
    free(v);
    free(idx);
}

// A font atlas: one SIZE x SIZE texture in format F, glyph-sized pieces
// written into it at scattered places with glTexSubImage2D, a draw sampling
// it after each few (as a game draws text while it caches new glyphs), then
// the whole atlas drawn 1:1 and compared.
static GLubyte atlas_byte(int x, int y, int c) { return (GLubyte) (x * 7 + y * 13 + c * 101 + ((x ^ y) & 31)); }
static void check_atlas(GLenum f, int size, int draw_between) {
    int b = bpp(f);
    GLuint tex, out, fbo;
    gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);
    gl.GenTextures(1, &tex);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    GLubyte *zero = calloc((size_t) size * size * b, 1);
    gl.TexImage2D(GL_TEXTURE_2D, 0, (GLint) f, size, size, 0, f, GL_UNSIGNED_BYTE, zero);
    free(zero);
    gl.GenTextures(1, &out);
    gl.BindTexture(GL_TEXTURE_2D, out);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, size, size, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    gl.GenFramebuffers(1, &fbo);
    gl.BindFramebuffer(GL_FRAMEBUFFER, fbo);
    gl.FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, out, 0);
    gl.Viewport(0, 0, size, size);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    GLfloat v[] = {-1, -1, 0, 0, 1, -1, 1, 0, -1, 1, 0, 1, 1, 1, 1, 1};
    gl.BindBuffer(GL_ARRAY_BUFFER, vbo);
    gl.BufferData(GL_ARRAY_BUFFER, sizeof v, v, GL_STATIC_DRAW);
    gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, 16, (void *) 0);
    gl.VertexAttribPointer(1, 2, GL_FLOAT, 0, 16, (void *) 8);
    gl.EnableVertexAttribArray(0);
    gl.EnableVertexAttribArray(1);
    // Glyphs in rows, like a glyph cache's shelf packing: odd sizes.
    static GLubyte glyph[64 * 64 * 4];
    int x = 1, y = 1, row_h = 0, n = 0;
    for (;;) {
        int gw = 3 + (n * 7) % 29, gh = 5 + (n * 11) % 31;
        if (x + gw >= size) { x = 1; y += row_h + 1; row_h = 0; }
        if (y + gh >= size) break;
        for (int yy = 0; yy < gh; yy++)
            for (int xx = 0; xx < gw; xx++)
                for (int c = 0; c < b; c++)
                    glyph[(yy * gw + xx) * b + c] = atlas_byte(x + xx, y + yy, c);
        gl.TexSubImage2D(GL_TEXTURE_2D, 0, x, y, gw, gh, f, GL_UNSIGNED_BYTE, glyph);
        if (draw_between && n % 5 == 4)
            gl.DrawArrays(GL_TRIANGLE_STRIP, 0, 4);
        x += gw + 1;
        if (gh > row_h) row_h = gh;
        n++;
    }
    gl.ClearColor(0.5f, 0.5f, 0.5f, 0.5f);
    gl.Clear(GL_COLOR_BUFFER_BIT);
    gl.DrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    GLubyte *got = malloc((size_t) size * size * 4);
    gl.PixelStorei(GL_PACK_ALIGNMENT, 1);
    gl.ReadPixels(0, 0, size, size, GL_RGBA, GL_UNSIGNED_BYTE, got);
    gl.Finish();
    // Rebuild what the atlas should hold: the same packing, in memory.
    GLubyte *want = calloc((size_t) size * size * b, 1);
    x = 1; y = 1; row_h = 0; n = 0;
    for (;;) {
        int gw = 3 + (n * 7) % 29, gh = 5 + (n * 11) % 31;
        if (x + gw >= size) { x = 1; y += row_h + 1; row_h = 0; }
        if (y + gh >= size) break;
        for (int yy = 0; yy < gh; yy++)
            for (int xx = 0; xx < gw; xx++)
                for (int c = 0; c < b; c++)
                    want[((y + yy) * size + x + xx) * b + c] = atlas_byte(x + xx, y + yy, c);
        x += gw + 1;
        if (gh > row_h) row_h = gh;
        n++;
    }
    int wrong = 0, fx = -1, fy = -1;
    for (int yy = 0; yy < size; yy++)
        for (int xx = 0; xx < size; xx++) {
            GLubyte e[4], *t = want + (yy * size + xx) * b;
            switch (f) {
                case GL_RGBA: memcpy(e, t, 4); break;
                case GL_BGRA_EXT: e[0] = t[2]; e[1] = t[1]; e[2] = t[0]; e[3] = t[3]; break;
                case GL_RGB: memcpy(e, t, 3); e[3] = 255; break;
                case GL_LUMINANCE_ALPHA: e[0] = e[1] = e[2] = t[0]; e[3] = t[1]; break;
                case GL_LUMINANCE: e[0] = e[1] = e[2] = t[0]; e[3] = 255; break;
                default: e[0] = e[1] = e[2] = 0; e[3] = t[0]; break;
            }
            if (memcmp(e, got + (yy * size + xx) * 4, 4) != 0) {
                if (!wrong) { fx = xx; fy = yy; }
                wrong++;
            }
        }
    cases++;
    if (wrong) {
        failures++;
        printf("atlas_%s_%d_%s: FAIL %d of %d texels wrong, first at (%d,%d), %d glyphs\n", fname(f), size,
               draw_between ? "drawn_between" : "uploads_only", wrong, size * size, fx, fy, n);
    }
    gl.DeleteFramebuffers(1, &fbo);
    GLuint t2[2] = {tex, out};
    gl.DeleteTextures(2, t2);
    free(got);
    free(want);
}

// SuperTuxKart's legacy text draw, as irrlicht's GLES2 driver makes it:
// S3DVertex (position 3 floats of which 2 are used, normal 3 floats, colour 4
// normalized bytes, texture coordinates 2 floats: 36 bytes), every attribute
// enabled from client memory, the normal unused by the shader, and 16-bit
// indices from client memory: QUADS quads in one glDrawElements.
static GLuint prog_color;
static void stk_batch(int quads, int cols, int rows, int row0, int total_rows, int textured_quad_between);
static void check_stk_text(int quads, int cols) {
    int W = cols * 4, rows = (quads + cols - 1) / cols, H = rows * 4;
    GLubyte *texels = malloc((size_t) quads * 4);
    for (int i = 0; i < quads * 4; i++) texels[i] = texel(i / 4 % 64, i / 4 / 64, i % 4);
    GLuint tex, out, fbo;
    gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);
    gl.GenTextures(1, &tex);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, quads, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, texels);
    gl.GenTextures(1, &out);
    gl.BindTexture(GL_TEXTURE_2D, out);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, W, H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    gl.GenFramebuffers(1, &fbo);
    gl.BindFramebuffer(GL_FRAMEBUFFER, fbo);
    gl.FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, out, 0);
    gl.Viewport(0, 0, W, H);
    gl.ClearColor(0.5f, 0.5f, 0.5f, 0.5f);
    gl.Clear(GL_COLOR_BUFFER_BIT);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.UseProgram(prog_color);
    struct vert { GLfloat pos[3], normal[3]; GLubyte color[4]; GLfloat tc[2]; };
    struct vert *v = calloc((size_t) quads * 4, sizeof *v);
    uint16_t *idx = malloc((size_t) quads * 6 * 2);
    for (int q = 0; q < quads; q++) {
        int cx = q % cols, cy = q / cols;
        GLfloat x0 = -1 + 2.0f * cx / cols, x1 = -1 + 2.0f * (cx + 1) / cols;
        GLfloat y0 = -1 + 2.0f * cy / rows, y1 = -1 + 2.0f * (cy + 1) / rows;
        GLfloat sc = (q + 0.5f) / quads;
        GLfloat xs[4] = {x0, x1, x1, x0}, ys[4] = {y0, y0, y1, y1};
        for (int c = 0; c < 4; c++) {
            struct vert *p = &v[q * 4 + c];
            p->pos[0] = xs[c]; p->pos[1] = ys[c]; p->pos[2] = 0;
            p->normal[0] = 0; p->normal[1] = 0; p->normal[2] = 1;
            memset(p->color, 255, 4);
            p->tc[0] = sc; p->tc[1] = 0.5f;
        }
        uint16_t b = (uint16_t) (q * 4);
        uint16_t six[6] = {b, (uint16_t) (b + 1), (uint16_t) (b + 2), b, (uint16_t) (b + 2), (uint16_t) (b + 3)};
        memcpy(idx + q * 6, six, sizeof six);
    }
    gl.BindBuffer(GL_ARRAY_BUFFER, 0);
    gl.BindBuffer(GL_ELEMENT_ARRAY_BUFFER, 0);
    for (int a = 0; a < 4; a++) gl.EnableVertexAttribArray((GLuint) a);
    gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, sizeof *v, v->pos);
    gl.VertexAttribPointer(1, 2, GL_FLOAT, 0, sizeof *v, v->tc);
    gl.VertexAttribPointer(2, 4, GL_UNSIGNED_BYTE, 1, sizeof *v, v->color);
    gl.VertexAttribPointer(3, 3, GL_FLOAT, 0, sizeof *v, v->normal);
    while (GetError() != 0) {}
    gl.DrawElements(GL_TRIANGLES, quads * 6, GL_UNSIGNED_SHORT, idx);
    GLenum draw_error = GetError();
    GLubyte *got = malloc((size_t) W * H * 4);
    gl.PixelStorei(GL_PACK_ALIGNMENT, 1);
    gl.ReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, got);
    gl.Finish();
    int wrong = 0, first = -1;
    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++) {
            int q = (y / 4) * cols + x / 4;
            GLubyte e[4] = {128, 128, 128, 128};
            if (q < quads) expect_rgba(GL_RGBA, q % 64, q / 64, e);
            if (memcmp(e, got + (y * W + x) * 4, 4) != 0) { if (first < 0) first = q; wrong++; }
        }
    cases++;
    if (wrong || draw_error) {
        failures++;
        printf("stk_text_%d_quads: FAIL %d of %d pixels wrong, first in quad %d; GL error 0x%x\n",
               quads, wrong, W * H, first, draw_error);
    }
    for (int a = 2; a < 4; a++) gl.DisableVertexAttribArray((GLuint) a);
    gl.UseProgram(prog);
    gl.DeleteFramebuffers(1, &fbo);
    GLuint t2[2] = {tex, out};
    gl.DeleteTextures(2, t2);
    free(texels); free(v); free(idx); free(got);
}

// One text batch drawn into rows ROW0.. of a TOTAL_ROWS-row target, quad Q
// sampling texel Q % 64 of the bound 64 x 1 texture; with
// TEXTURED_QUAD_BETWEEN an image-style 4-vertex client-array draw (off to
// the side, into column 0 of the last row) goes first, as a menu draws icons
// between its strings.
static void stk_batch(int quads, int cols, int rows, int row0, int total_rows, int textured_quad_between) {
    struct vert { GLfloat pos[3], normal[3]; GLubyte color[4]; GLfloat tc[2]; };
    struct vert *v = calloc((size_t) quads * 4, sizeof *v);
    uint16_t *idx = malloc((size_t) quads * 6 * 2);
    if (textured_quad_between) {
        struct vert img[4];
        memset(img, 0, sizeof img);
        GLfloat ys0 = -1 + 2.0f * (total_rows - 1) / total_rows;
        GLfloat xs[4] = {-1, -1 + 2.0f / cols, -1 + 2.0f / cols, -1}, ys[4] = {ys0, ys0, 1, 1};
        for (int c = 0; c < 4; c++) {
            img[c].pos[0] = xs[c]; img[c].pos[1] = ys[c];
            memset(img[c].color, 255, 4);
            img[c].tc[0] = 63.5f / 64; img[c].tc[1] = 0.5f;
        }
        gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, sizeof *img, img->pos);
        gl.VertexAttribPointer(1, 2, GL_FLOAT, 0, sizeof *img, img->tc);
        gl.VertexAttribPointer(2, 4, GL_UNSIGNED_BYTE, 1, sizeof *img, img->color);
        gl.VertexAttribPointer(3, 3, GL_FLOAT, 0, sizeof *img, img->normal);
        // A fan of four, as irrlicht draws an image: Metal has none, so
        // zink turns it into a triangle list with indices of its own.
        static const uint16_t quad_idx[4] = {0, 1, 2, 3};
        gl.DrawElements(GL_TRIANGLE_FAN, 4, GL_UNSIGNED_SHORT, quad_idx);
    }
    for (int q = 0; q < quads; q++) {
        int cx = q % cols, cy = row0 + q / cols;
        GLfloat x0 = -1 + 2.0f * cx / cols, x1 = -1 + 2.0f * (cx + 1) / cols;
        GLfloat y0 = -1 + 2.0f * cy / total_rows, y1 = -1 + 2.0f * (cy + 1) / total_rows;
        GLfloat sc = (q % 64 + 0.5f) / 64;
        GLfloat xs[4] = {x0, x1, x1, x0}, ys[4] = {y0, y0, y1, y1};
        for (int c = 0; c < 4; c++) {
            struct vert *p = &v[q * 4 + c];
            p->pos[0] = xs[c]; p->pos[1] = ys[c];
            p->normal[2] = 1;
            memset(p->color, 255, 4);
            p->tc[0] = sc; p->tc[1] = 0.5f;
        }
        uint16_t b = (uint16_t) (q * 4);
        uint16_t six[6] = {b, (uint16_t) (b + 1), (uint16_t) (b + 2), b, (uint16_t) (b + 2), (uint16_t) (b + 3)};
        memcpy(idx + q * 6, six, sizeof six);
    }
    (void) rows;
    gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, sizeof *v, v->pos);
    gl.VertexAttribPointer(1, 2, GL_FLOAT, 0, sizeof *v, v->tc);
    gl.VertexAttribPointer(2, 4, GL_UNSIGNED_BYTE, 1, sizeof *v, v->color);
    gl.VertexAttribPointer(3, 3, GL_FLOAT, 0, sizeof *v, v->normal);
    gl.DrawElements(GL_TRIANGLES, quads * 6, GL_UNSIGNED_SHORT, idx);
    // The arrays go now, as a game's do: the driver must have copied them.
    memset(v, 0x55, (size_t) quads * 4 * sizeof *v);
    memset(idx, 0x55, (size_t) quads * 6 * 2);
    free(v);
    free(idx);
}

// A menu's frame: BATCHES text batches of varying length, back to back with
// no wait between them, each into its own rows, with an image draw before
// each when IMAGES; then one read of the whole target.
static void check_stk_frame(int batches, int images, int depth_cull) {
    enum { COLS = 32 };
    int counts[256], rows_of[256], total_rows = 1;
    for (int i = 0; i < batches; i++) {
        counts[i] = 1 + (i * 13) % 45;
        rows_of[i] = (counts[i] + COLS - 1) / COLS;
        total_rows += rows_of[i];
    }
    int W = COLS * 4, H = total_rows * 4;
    GLubyte texels[64 * 4];
    for (int i = 0; i < 64 * 4; i++) texels[i] = texel(i / 4, 0, i % 4);
    GLuint tex, out, fbo;
    gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);
    gl.GenTextures(1, &tex);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 64, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, texels);
    gl.GenTextures(1, &out);
    gl.BindTexture(GL_TEXTURE_2D, out);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, W, H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    gl.GenFramebuffers(1, &fbo);
    gl.BindFramebuffer(GL_FRAMEBUFFER, fbo);
    gl.FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, out, 0);
    GLuint rb = 0;
    if (depth_cull) {
        // As SuperTuxKart's menus run: a depth buffer, depth test LEQUAL,
        // and back faces culled (its quads face the front).
        gl.GenRenderbuffers(1, &rb);
        gl.BindRenderbuffer(GL_RENDERBUFFER, rb);
        gl.RenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH_COMPONENT16, W, H);
        gl.FramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_ATTACHMENT, GL_RENDERBUFFER, rb);
        gl.Enable(GL_DEPTH_TEST);
        gl.DepthFunc(GL_LEQUAL);
        gl.Enable(GL_CULL_FACE);
        gl.FrontFace(GL_CCW);
    }
    gl.Viewport(0, 0, W, H);
    gl.ClearColor(0.5f, 0.5f, 0.5f, 0.5f);
    gl.Clear(GL_COLOR_BUFFER_BIT | (depth_cull ? GL_DEPTH_BUFFER_BIT : 0));
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.UseProgram(prog_color);
    gl.BindBuffer(GL_ARRAY_BUFFER, 0);
    gl.BindBuffer(GL_ELEMENT_ARRAY_BUFFER, 0);
    for (int a = 0; a < 4; a++) gl.EnableVertexAttribArray((GLuint) a);
    while (GetError() != 0) {}
    int row = 0;
    for (int i = 0; i < batches; i++) {
        stk_batch(counts[i], COLS, rows_of[i], row, total_rows, images);
        row += rows_of[i];
    }
    GLenum draw_error = GetError();
    GLubyte *got = malloc((size_t) W * H * 4);
    gl.PixelStorei(GL_PACK_ALIGNMENT, 1);
    gl.ReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, got);
    gl.Finish();
    int wrong = 0, first_batch = -1;
    row = 0;
    for (int i = 0; i < batches; i++) {
        for (int r = 0; r < rows_of[i] * 4; r++)
            for (int x = 0; x < W; x++) {
                int y = row * 4 + r, q = (r / 4) * COLS + x / 4;
                GLubyte e[4] = {128, 128, 128, 128};
                if (q < counts[i]) expect_rgba(GL_RGBA, q % 64, 0, e);
                if (memcmp(e, got + (y * W + x) * 4, 4) != 0) { if (first_batch < 0) first_batch = i; wrong++; }
            }
        row += rows_of[i];
    }
    cases++;
    if (wrong || draw_error) {
        failures++;
        printf("stk_frame_%d_batches%s%s: FAIL %d pixels wrong, first in batch %d; GL error 0x%x\n",
               batches, images ? "_with_images" : "", depth_cull ? "_depth_cull" : "", wrong, first_batch, draw_error);
    }
    if (depth_cull) {
        gl.Disable(GL_DEPTH_TEST);
        gl.Disable(GL_CULL_FACE);
        gl.DeleteRenderbuffers(1, &rb);
    }
    for (int a = 2; a < 4; a++) gl.DisableVertexAttribArray((GLuint) a);
    gl.UseProgram(prog);
    gl.DeleteFramebuffers(1, &fbo);
    GLuint t2[2] = {tex, out};
    gl.DeleteTextures(2, t2);
    free(got);
}

// A triangle fan and a triangle list drawn with the same program and state,
// so a driver with dynamic topology (zink) draws both with one pipeline:
// FAN_FIRST builds it for the fan, else for the list. MoltenVK took whether to
// turn a draw from a fan into triangles from the pipeline's topology, not the
// draw's, so a list drawn after a fan came out as a fan (every triangle on
// vertex 0: SuperTuxKart's text smeared into wedges) and a fan drawn after a
// list came out as a list (half of each image). The blend function picked is
// one no other case uses, so the pipeline is a new one.
static void check_fan_and_list(int fan_first) {
    enum { W = 32, H = 16 };
    struct vert { GLfloat pos[2]; GLubyte color[4]; };
    // The fan: the left half, red. The list: two quads on the right, green,
    // with a gap between them that a fan would fill.
    static const struct vert fan[4] = {
        {{-1, -1}, {255, 0, 0, 255}}, {{0, -1}, {255, 0, 0, 255}},
        {{0, 1}, {255, 0, 0, 255}}, {{-1, 1}, {255, 0, 0, 255}},
    };
    static const struct vert list[8] = {
        {{0.25f, -1}, {0, 255, 0, 255}}, {{0.5f, -1}, {0, 255, 0, 255}},
        {{0.5f, 1}, {0, 255, 0, 255}}, {{0.25f, 1}, {0, 255, 0, 255}},
        {{0.75f, -1}, {0, 255, 0, 255}}, {{1, -1}, {0, 255, 0, 255}},
        {{1, 1}, {0, 255, 0, 255}}, {{0.75f, 1}, {0, 255, 0, 255}},
    };
    static const uint16_t fan_idx[4] = {0, 1, 2, 3};
    static const uint16_t list_idx[12] = {0, 1, 2, 0, 2, 3, 4, 5, 6, 4, 6, 7};
    static const GLubyte white[4] = {255, 255, 255, 255};
    GLuint tex, out, fbo;
    gl.PixelStorei(GL_UNPACK_ALIGNMENT, 1);
    gl.GenTextures(1, &tex);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    gl.TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 1, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, white);
    gl.GenTextures(1, &out);
    gl.BindTexture(GL_TEXTURE_2D, out);
    gl.TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, W, H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    gl.GenFramebuffers(1, &fbo);
    gl.BindFramebuffer(GL_FRAMEBUFFER, fbo);
    gl.FramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, out, 0);
    gl.Viewport(0, 0, W, H);
    gl.ClearColor(0.5f, 0.5f, 0.5f, 0.5f);
    gl.Clear(GL_COLOR_BUFFER_BIT);
    gl.BindTexture(GL_TEXTURE_2D, tex);
    gl.UseProgram(prog_color);
    gl.BindBuffer(GL_ARRAY_BUFFER, 0);
    gl.BindBuffer(GL_ELEMENT_ARRAY_BUFFER, 0);
    // Opaque colours, so either function leaves the source as it is.
    gl.Enable(GL_BLEND);
    if (fan_first) gl.BlendFunc(GL_ONE, GL_ZERO);
    else gl.BlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    gl.EnableVertexAttribArray(0);
    gl.EnableVertexAttribArray(2);
    gl.DisableVertexAttribArray(1);
    gl.DisableVertexAttribArray(3);
    while (GetError() != 0) {}
    for (int k = 0; k < 2; k++) {
        if ((k == 0) == (fan_first != 0)) {
            gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, sizeof *fan, fan->pos);
            gl.VertexAttribPointer(2, 4, GL_UNSIGNED_BYTE, 1, sizeof *fan, fan->color);
            gl.DrawElements(GL_TRIANGLE_FAN, 4, GL_UNSIGNED_SHORT, fan_idx);
        } else {
            gl.VertexAttribPointer(0, 2, GL_FLOAT, 0, sizeof *list, list->pos);
            gl.VertexAttribPointer(2, 4, GL_UNSIGNED_BYTE, 1, sizeof *list, list->color);
            gl.DrawElements(GL_TRIANGLES, 12, GL_UNSIGNED_SHORT, list_idx);
        }
    }
    GLenum draw_error = GetError();
    GLubyte got[W * H * 4];
    gl.PixelStorei(GL_PACK_ALIGNMENT, 1);
    gl.ReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, got);
    gl.Finish();
    int fan_wrong = 0, list_wrong = 0;
    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++) {
            GLubyte e[4] = {128, 128, 128, 128};
            int in_fan = x < 16, in_list = (x >= 20 && x < 24) || x >= 28;
            if (in_fan) { e[0] = 255; e[1] = 0; e[2] = 0; e[3] = 255; }
            if (in_list) { e[0] = 0; e[1] = 255; e[2] = 0; e[3] = 255; }
            if (memcmp(e, got + (y * W + x) * 4, 4) != 0) {
                if (in_fan) fan_wrong++;
                else list_wrong++;
            }
        }
    cases++;
    if (fan_wrong || list_wrong || draw_error) {
        failures++;
        printf("%s: FAIL fan %d pixels wrong, list (and around it) %d; GL error 0x%x\n",
               fan_first ? "fan_then_list" : "list_then_fan", fan_wrong, list_wrong, draw_error);
    }
    gl.Disable(GL_BLEND);
    gl.DisableVertexAttribArray(2);
    gl.EnableVertexAttribArray(1);
    gl.UseProgram(prog);
    gl.DeleteFramebuffers(1, &fbo);
    GLuint t2[2] = {tex, out};
    gl.DeleteTextures(2, t2);
}

int main(void) {
    void *le = dlopen("libEGL.so.1", RTLD_NOW), *lg = dlopen("libGLESv2.so.2", RTLD_NOW);
    if (!le || !lg) {
        printf("SKIP: no libEGL.so.1 / libGLESv2.so.2\n");
        return 0;
    }
    *(void **) &egl.GetPlatformDisplay = dlsym(le, "eglGetPlatformDisplay");
    if (!egl.GetPlatformDisplay) { printf("SKIP: no eglGetPlatformDisplay\n"); return 0; }
    LOAD(le, egl, "egl", Initialize); LOAD(le, egl, "egl", BindAPI);
    LOAD(le, egl, "egl", ChooseConfig); LOAD(le, egl, "egl", CreateContext);
    LOAD(le, egl, "egl", MakeCurrent);
    LOAD(lg, gl, "gl", GetString); LOAD(lg, gl, "gl", GenTextures); LOAD(lg, gl, "gl", BindTexture);
    LOAD(lg, gl, "gl", TexImage2D); LOAD(lg, gl, "gl", TexSubImage2D); LOAD(lg, gl, "gl", TexParameteri);
    LOAD(lg, gl, "gl", PixelStorei); LOAD(lg, gl, "gl", GenFramebuffers); LOAD(lg, gl, "gl", BindFramebuffer);
    LOAD(lg, gl, "gl", FramebufferTexture2D); LOAD(lg, gl, "gl", CheckFramebufferStatus);
    LOAD(lg, gl, "gl", CreateShader); LOAD(lg, gl, "gl", ShaderSource); LOAD(lg, gl, "gl", CompileShader);
    LOAD(lg, gl, "gl", GetShaderiv); LOAD(lg, gl, "gl", CreateProgram); LOAD(lg, gl, "gl", AttachShader);
    LOAD(lg, gl, "gl", BindAttribLocation); LOAD(lg, gl, "gl", LinkProgram); LOAD(lg, gl, "gl", GetProgramiv);
    LOAD(lg, gl, "gl", UseProgram); LOAD(lg, gl, "gl", VertexAttribPointer);
    LOAD(lg, gl, "gl", EnableVertexAttribArray); LOAD(lg, gl, "gl", DisableVertexAttribArray); LOAD(lg, gl, "gl", Viewport); LOAD(lg, gl, "gl", ClearColor);
    LOAD(lg, gl, "gl", Clear); LOAD(lg, gl, "gl", DrawArrays); LOAD(lg, gl, "gl", DrawElements);
    LOAD(lg, gl, "gl", GenRenderbuffers); LOAD(lg, gl, "gl", BindRenderbuffer); LOAD(lg, gl, "gl", RenderbufferStorage);
    LOAD(lg, gl, "gl", FramebufferRenderbuffer); LOAD(lg, gl, "gl", DeleteRenderbuffers); LOAD(lg, gl, "gl", Enable);
    LOAD(lg, gl, "gl", Disable); LOAD(lg, gl, "gl", DepthFunc); LOAD(lg, gl, "gl", BlendFunc); LOAD(lg, gl, "gl", FrontFace); LOAD(lg, gl, "gl", ReadPixels);
    LOAD(lg, gl, "gl", Finish); LOAD(lg, gl, "gl", DeleteTextures); LOAD(lg, gl, "gl", DeleteFramebuffers);
    LOAD(lg, gl, "gl", GenBuffers); LOAD(lg, gl, "gl", BindBuffer); LOAD(lg, gl, "gl", BufferData);

    EGLDisplay d = egl.GetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, NULL, NULL);
    EGLint maj, min, n;
    if (!d || !egl.Initialize(d, &maj, &min)) { printf("SKIP: no surfaceless EGL display\n"); return 0; }
    egl.BindAPI(EGL_OPENGL_ES_API);
    EGLint attrs[] = {EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_NONE};
    EGLConfig cfg;
    if (!egl.ChooseConfig(d, attrs, &cfg, 1, &n) || n < 1) {
        EGLint attrs2[] = {EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE};
        if (!egl.ChooseConfig(d, attrs2, &cfg, 1, &n) || n < 1) { printf("SKIP: no ES2 config\n"); return 0; }
    }
    EGLint cattrs[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    EGLContext ctx = egl.CreateContext(d, cfg, NULL, cattrs);
    if (!ctx || !egl.MakeCurrent(d, NULL, NULL, ctx)) { printf("SKIP: no ES2 context\n"); return 0; }
    printf("renderer: %s\nversion: %s\n", gl.GetString(GL_RENDERER), gl.GetString(GL_VERSION));

    const char *vs = "attribute vec2 p; attribute vec2 t; varying vec2 v;"
                     "void main() { v = t; gl_Position = vec4(p, 0.0, 1.0); }";
    const char *fs = "precision mediump float; uniform sampler2D s; varying vec2 v;"
                     "void main() { gl_FragColor = texture2D(s, v); }";
    GLuint sv = gl.CreateShader(GL_VERTEX_SHADER), sf = gl.CreateShader(GL_FRAGMENT_SHADER);
    gl.ShaderSource(sv, 1, &vs, NULL); gl.CompileShader(sv);
    gl.ShaderSource(sf, 1, &fs, NULL); gl.CompileShader(sf);
    GLint ok;
    gl.GetShaderiv(sf, GL_COMPILE_STATUS, &ok);
    prog = gl.CreateProgram();
    gl.AttachShader(prog, sv); gl.AttachShader(prog, sf);
    gl.BindAttribLocation(prog, 0, "p"); gl.BindAttribLocation(prog, 1, "t");
    gl.LinkProgram(prog);
    gl.GetProgramiv(prog, GL_LINK_STATUS, &ok);
    if (!ok) { printf("FAIL: shader program did not link\n"); return 1; }
    {
        // As irrlicht's 2D shader: the position a vec4 fed two components,
        // so z and w are GL's defaults, 0 and 1.
        const char *vs2 = "attribute vec4 p; attribute vec2 t; attribute vec4 c; attribute vec3 n; varying vec2 v; varying vec4 vc;"
                          "void main() { v = t; vc = c; gl_Position = p; }";
        const char *fs2 = "precision mediump float; uniform sampler2D s; varying vec2 v; varying vec4 vc;"
                          "void main() { gl_FragColor = texture2D(s, v) * vc; }";
        GLuint a = gl.CreateShader(GL_VERTEX_SHADER), b2 = gl.CreateShader(GL_FRAGMENT_SHADER);
        gl.ShaderSource(a, 1, &vs2, NULL); gl.CompileShader(a);
        gl.ShaderSource(b2, 1, &fs2, NULL); gl.CompileShader(b2);
        prog_color = gl.CreateProgram();
        gl.AttachShader(prog_color, a); gl.AttachShader(prog_color, b2);
        gl.BindAttribLocation(prog_color, 0, "p"); gl.BindAttribLocation(prog_color, 1, "t");
        gl.BindAttribLocation(prog_color, 2, "c"); gl.BindAttribLocation(prog_color, 3, "n");
        gl.LinkProgram(prog_color);
        GLint linked;
        gl.GetProgramiv(prog_color, GL_LINK_STATUS, &linked);
        if (!linked) { printf("FAIL: colour program did not link\n"); return 1; }
    }
    gl.UseProgram(prog);
    gl.GenBuffers(1, &vbo);
    *(void **) &GetError = dlsym(lg, "glGetError");
    if (!GetError) { printf("SKIP: no glGetError\n"); return 0; }

    GLenum formats[] = {GL_BGRA_EXT, GL_RGBA, GL_RGB, GL_LUMINANCE_ALPHA, GL_LUMINANCE, GL_ALPHA};
    int sizes[][2] = {{1, 1}, {3, 5}, {13, 7}, {17, 9}, {31, 4}, {64, 8}, {65, 3}, {255, 2}};
    for (unsigned fi = 0; fi < sizeof formats / sizeof *formats; fi++)
        for (unsigned si = 0; si < sizeof sizes / sizeof *sizes; si++)
            for (int align = 1; align <= 4; align += 3)
                for (int sub = 0; sub <= 1; sub++)
                    for (int client = 0; client <= 1; client++)
                        check(formats[fi], sizes[si][0], sizes[si][1], align, sub, client);
    GLenum types[] = {GL_UNSIGNED_SHORT, GL_UNSIGNED_BYTE};
    int offsets[] = {-1, 0, 2, 6};
    for (int ti = 0; ti < 2; ti++)
        for (int oi = 0; oi < 4; oi++)
            for (int cv = 0; cv <= 1; cv++)
                for (int fq = 0; fq <= 3; fq += 3)
                    check_batch(types[ti], types[ti] == GL_UNSIGNED_BYTE && offsets[oi] > 0 ? offsets[oi] - 1 : offsets[oi], cv, fq, 16);
    for (unsigned fi = 0; fi < sizeof formats / sizeof *formats; fi++)
        for (int size = 256; size <= 1024; size *= 2)
            for (int db = 0; db <= 1; db++)
                check_atlas(formats[fi], size, db);
    check_fan_and_list(1);
    check_fan_and_list(0);
    int text_quads[] = {1, 2, 5, 17, 60, 250, 1000};
    for (unsigned qi = 0; qi < sizeof text_quads / sizeof *text_quads; qi++)
        check_stk_text(text_quads[qi], 32);
    int frame_batches[] = {2, 10, 40, 120, 250};
    for (unsigned bi = 0; bi < sizeof frame_batches / sizeof *frame_batches; bi++)
        for (int im = 0; im <= 1; im++)
            for (int dc = 0; dc <= 1; dc++)
                check_stk_frame(frame_batches[bi], im, dc);
    // Strides that are not 16, and changing from one draw to the next.
    int strides[] = {36, 16, 20, 44, 36, 24, 36, 28, 52, 16, 36};
    for (unsigned si = 0; si < sizeof strides / sizeof *strides; si++)
        for (int cv = 0; cv <= 1; cv++)
            check_batch(GL_UNSIGNED_SHORT, -1, cv, 0, strides[si]);
    printf("gles2_texture_upload: %s (%d of %d cases wrong)\n", failures ? "FAIL" : "PASS", failures, cases);
    return failures ? 1 : 0;
}
