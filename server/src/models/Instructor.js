import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';

// Instructor Portal account.
//
// Security notes:
//  - `password` is stored as a bcrypt HASH (never plaintext). A pre('save')
//    hook hashes it, and it is `select: false` so queries don't return it
//    unless they explicitly ask (`.select('+password')`).
//  - `apiKey` / `privateEmail` / `privatePhone` are `select: false` too, so even
//    if a filter matches a document, these secrets are never serialized back.
const instructorSchema = new mongoose.Schema(
  {
    name: { type: String, required: true },
    username: { type: String, required: true, unique: true, trim: true },
    password: { type: String, required: true, select: false },
    department: { type: String },
    role: { type: String, default: 'instructor' }, // 'instructor' | 'superadmin'

    // Sensitive fields: hidden by default, never in a normal response.
    apiKey: { type: String, select: false },
    privateEmail: { type: String, select: false },
    privatePhone: { type: String, select: false }
  },
  { timestamps: true }
);

// Hash the password whenever it is set or changed. Runs on .save() and
// .create() (so the seed and tests both get hashed passwords).
instructorSchema.pre('save', async function hashPassword() {
  if (!this.isModified('password')) return;
  this.password = await bcrypt.hash(this.password, 10);
});

// Compare a candidate plaintext password against the stored hash.
instructorSchema.methods.comparePassword = function comparePassword(candidate) {
  return bcrypt.compare(candidate, this.password);
};

export const Instructor = mongoose.model('Instructor', instructorSchema);
