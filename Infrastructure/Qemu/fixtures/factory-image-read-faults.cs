using System;
using System.IO;

namespace Elysium.Installation.Tests
{
    // Read-only fault injection; the original factory file is never modified.
    public sealed class ReadFault : Stream
    {
        readonly Stream source;
        readonly long flip;
        readonly long limit;
        public ReadFault(Stream source, long flip, long limit) { this.source = source; this.flip = flip; this.limit = limit; }
        public override int Read(byte[] bytes, int offset, int count)
        {
            long position = source.Position;
            int read = source.Read(bytes, offset, (int)Math.Min(count, Math.Max(0, limit - position)));
            if (flip >= position && flip < position + read) bytes[offset + (int)(flip - position)] ^= 1;
            return read;
        }
        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return true; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { return limit; } }
        public override long Position { get { return source.Position; } set { source.Position = value; } }
        public override long Seek(long offset, SeekOrigin origin) { return source.Seek(offset, origin); }
        public override void Flush() { }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] bytes, int offset, int count) { throw new NotSupportedException(); }
    }
}
