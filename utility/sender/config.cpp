#include "config.hpp"

#include <popl/include/popl.hpp>

#include <stdexcept>

namespace netfilter {

Config::Config(int argc, char *argv[]) {
    auto op = popl::OptionParser();
    auto type_opt = op.add<popl::Value<unsigned>>("t", "type", "Type of test packets", static_cast<unsigned>(TestType::nothing));
    auto help_opt = op.add<popl::Switch>("h", "help", "Help information.");
    op.parse(argc, argv);
    if (help_opt->is_set()) {
        throw std::logic_error(op.description());
    }
    type = static_cast<TestType>(type_opt->value());
}

} // namespace netfilter
