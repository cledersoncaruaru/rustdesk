import 'package:flutter/material.dart';

class AcademicBrand extends StatelessWidget {
  const AcademicBrand({super.key});

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.all(12),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 340),
        child: DecoratedBox(
          decoration: BoxDecoration(
            color: Colors.white,
            borderRadius: BorderRadius.circular(8),
          ),
          child: Image.asset(
            'assets/academic-next.png',
            fit: BoxFit.contain,
            semanticLabel: 'Academic Next',
          ),
        ),
      ),
    );
  }
}
