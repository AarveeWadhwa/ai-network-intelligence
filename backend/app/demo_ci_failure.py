import ast
def parse_demo_values(first, second, third, fourth, fifth, sixth):
    return [
        ast.literal_eval(first),
        ast.literal_eval(second),
        ast.literal_eval(third),
        ast.literal_eval(fourth),
        ast.literal_eval(fifth),
        ast.literal_eval(sixth),
    ]
