import logging
import binascii
import unittest

import vivisect

import vivisect.symboliks.archs.i386 as i386sym
import vivisect.symboliks.archs.amd64 as amd64sym

import vivisect.symboliks.tests.data_i386 as i386_data
import vivisect.symboliks.tests.data_amd64 as amd64_data

import vivisect.symboliks.effects as sym_effects

logger = logging.getLogger(__name__)

xlators = {
    'amd64': amd64sym.Amd64SymbolikTranslator,
    'i386': i386sym.i386SymbolikTranslator,
}

answers = {
    'amd64': amd64_data.effects,
    'i386': i386_data.effects,
}


class TranslatorTests(unittest.TestCase):

    def _run_translator_test(self, arch):
        vw = vivisect.VivWorkspace()
        vw.setMeta('Architecture', arch)
        xlate = xlators[arch](vw)
        effects = answers[arch]

        failures = []
        for name, desc in effects.items():
            opbytes, tesva, testcons, testeffs = desc
            op = vw.arch.archParseOpcode(binascii.unhexlify(opbytes), 0, 0x400)
            xlate.translateOpcode(op)

            effs = [str(e) for e in xlate.getEffects()]
            cons = [str(c) for c in xlate.getConstraints()]

            try:
                self.assertEqual(len(effs), len(testeffs))
                self.assertEqual(len(cons), len(testcons))
            except AssertionError:
                failures.append(op)
                xlate.clearEffects()
                continue

            try:
                for e in testeffs:
                    if e.startswith('SKIP'):
                        continue
                    self.assertTrue(str(e) in effs)
                for c in testcons:
                    if c.startswith('SKIP'):
                        continue
                    self.assertTrue(str(c) in cons)
            except AssertionError:
                failures.append(op)
            except Exception as e:
                logger.warning('%s failed due to exception %s', op, str(e))
                failures.append(op)
            xlate.clearEffects()

        if failures:
            msg = ', '.join([str(o) for o in failures])
            self.fail('(Arch: %s) These instructions failed to produce correct effects: %s' % (arch, msg))

    def test_amd64_instructions(self):
        self._run_translator_test('amd64')

    def test_i386_instructions(self):
        self._run_translator_test('i386')

    def test_unmapped_mnemonic_emits_structured_effect(self):
        # An ENVI mnemonic with no i_* handler must produce an inspectable
        # UnmappedInstruction effect instead of a silently-logged DebugEffect,
        # so downstream analysis can detect incomplete lifts (vivisect/vivisect#755).
        vw = vivisect.VivWorkspace()
        vw.setMeta('Architecture', 'i386')
        xlate = xlators['i386'](vw)

        # craft an opcode with a mnemonic the i386 translator has no handler for
        # 0x37 is 'aaa' — a decimal-adjust instruction with no symbolik handler
        op = vw.arch.archParseOpcode(binascii.unhexlify('370f'), 0, 0x400)

        # ensure the translator really has no handler for this mnemonic
        if op.mnem in xlate._op_methods:
            self.skipTest('i386 translator gained a handler for %s' % op.mnem)

        eff = xlate.translateOpcode(op)
        self.assertIsInstance(eff, sym_effects.UnmappedInstruction)
        self.assertEqual(eff.va, 0x400)
        self.assertEqual(eff.mnem, op.mnem)
        # it must be visible via getEffects() too
        self.assertTrue(
            any(isinstance(e, sym_effects.UnmappedInstruction) for e in xlate.getEffects())
        )

    def test_get_coverage_reports_handler_count(self):
        # getCoverage() must report how many mnemonics have explicit handlers
        # (vivisect/vivisect#755).
        for arch in ('i386', 'amd64'):
            vw = vivisect.VivWorkspace()
            vw.setMeta('Architecture', arch)
            xlate = xlators[arch](vw)
            cov = xlate.getCoverage()
            self.assertIsInstance(cov, int)
            self.assertGreater(cov, 0)
